'use strict';
'require view';
'require rpc';
'require poll';
'require ui';
'require marmot.common as common';

const PAGE_SIZE = 25;

const callAlertAck = rpc.declare({
    object: 'marmot',
    method: 'alert_ack',
    params: [ 'id' ],
    reject: true
});

const callIgnoreList = rpc.declare({
    object: 'marmot',
    method: 'ignore_list',
    expect: { rules: [] }
});

const callIgnoreDel = rpc.declare({
    object: 'marmot',
    method: 'ignore_del',
    params: [ 'id' ],
    reject: true
});

/* Returns the details of @p alert as lines of "name: value". The text comes from the network, so
 * it is only set as text. */
function detailsOf(alert) {
    const lines = [];

    for (const key of Object.keys(alert.details || {}))
        lines.push(E('div', {}, [ '%s: %s'.format(key, alert.details[key]) ]));

    return E('div', {}, lines.length ? lines : [ '-' ]);
}

return view.extend({
    state: 'unacked',
    offset: 0,

    load() {
        /* A link can ask for a filter, such as ?state=open. */
        const wanted = new URLSearchParams(location.search).get('state');

        if ([ 'unacked', 'open', 'resolved', 'all' ].includes(wanted))
            this.state = wanted;

        return this.read(this.state, 0);
    },

    render(data) {
        this.readonly = !L.hasViewPermission();
        this.table = common.makeTable([ _('Severity'), _('Type'), _('Subject'), _('Summary'),
            _('Details'), _('First'), _('Last'), _('Count'), _('State'), _('Acknowledged'),
            '' ]);
        this.rules_table = common.makeTable([ _('Type'), _('Subject'), '' ]);
        this.pager = E('div', { 'class': 'cbi-page-actions' });

        const filter = E('select', {
            'class': 'cbi-input-select',
            'change': ev => this.goTo(ev.target.value, 0)
        }, [
            E('option', { 'value': 'unacked' }, [ _('Needs attention') ]),
            E('option', { 'value': 'open' }, [ _('Open') ]),
            E('option', { 'value': 'resolved' }, [ _('Past') ]),
            E('option', { 'value': 'all' }, [ _('All') ])
        ]);

        filter.value = this.state;
        this.update(data);

        poll.add(() => this.goTo(this.state, this.offset), 10);

        return E('div', {}, [
            E('h2', {}, [ _('Alerts') ]),
            E('div', { 'class': 'cbi-section' }, [
                E('div', {}, [ E('label', {}, [ _('Show') ]), ' ', filter ]),
                this.table,
                this.pager
            ]),
            E('div', { 'class': 'cbi-section' }, [
                E('h3', {}, [ _('Ignore rules') ]),
                this.rules_table
            ])
        ]);
    },

    /* Reads the page of alerts of the state @p state that starts at @p offset, and the ignore
     * rules. */
    read(state, offset) {
        return Promise.all([
            common.callAlerts(state, offset, PAGE_SIZE),
            L.resolveDefault(callIgnoreList(), [])
        ]);
    },

    /* Shows the page @p list of alerts, the ignore rules @p rules and the buttons to move
     * between the pages. */
    update([ list, rules ]) {
        /* The acknowledged alerts come after the others in the page, the order is kept
         * otherwise. */
        const alerts = (list.alerts || []).slice().sort((a, b) =>
            (a.acked ? 1 : 0) - (b.acked ? 1 : 0));

        this.total = list.total || 0;
        this.offset = list.offset || 0;

        common.fillTable(this.table, alerts.map(alert => ({ dim: !!alert.acked, cells: [
            E('span', { 'class': 'label' }, [ common.orDash(alert.severity) ]),
            common.typeLabel(alert.alert_type),
            common.subjectText(alert.subject),
            common.orDash(alert.summary),
            detailsOf(alert),
            common.formatTime(alert.first),
            common.formatTime(alert.last),
            String(alert.count || 1),
            common.stateText(alert),
            alert.acked ? common.formatTime(alert.acked) : '-',
            E('span', {}, [
                E('button', {
                    'class': 'cbi-button',
                    'disabled': this.readonly || alert.acked ? true : null,
                    'click': ui.createHandlerFn(this, 'handleAck', alert.id)
                }, [ _('Acknowledge') ]),
                ' ',
                E('button', {
                    'class': 'cbi-button',
                    'disabled': this.readonly ? true : null,
                    'click': () => this.showIgnore(alert)
                }, [ _('Ignore') ])
            ])
        ] })), _('No alerts'));

        common.fillTable(this.rules_table, rules.map(rule => [
            rule.alert_type ? common.typeLabel(rule.alert_type) : _('any type'),
            rule.subject ? common.subjectText(rule.subject) : _('any subject'),
            E('button', {
                'class': 'cbi-button cbi-button-negative',
                'disabled': this.readonly ? true : null,
                'click': ui.createHandlerFn(this, 'handleDelete', rule.id)
            }, [ _('Delete') ])
        ]), _('No ignore rules'));

        common.fillPager(this.pager, this.offset, this.total, PAGE_SIZE,
            offset => this.goTo(this.state, offset));
    },

    /* Shows the page of the state @p state that starts at @p offset. */
    goTo(state, offset) {
        this.state = state;

        return this.read(state, offset).then(data => this.update(data));
    },

    /* Acknowledges the alert @p id. */
    handleAck(id) {
        return callAlertAck(id).then(() => this.goTo(this.state, this.offset)).catch(e =>
            common.notify(_('The alert could not be acknowledged: %s').format(e.message || e),
                'danger'));
    },

    /* Asks what the alert @p alert is to be ignored for. */
    showIgnore(alert) {
        const subject = alert.subject && alert.subject.kind !== 'none' ? alert.subject : null;
        const options = [];

        if (subject)
            options.push(E('option', { 'value': 'subject' }, [
                _('This type for %s').format(common.subjectText(subject))
            ]));
        options.push(E('option', { 'value': 'type' }, [ _('This type everywhere') ]));

        const choice = E('select', { 'class': 'cbi-input-select' }, options);

        ui.showModal(_('Ignore alerts'), [
            E('p', {}, [ _('Alerts of the type "%s" are no longer raised.')
                .format(common.typeLabel(alert.alert_type)) ]),
            choice,
            E('div', { 'class': 'right' }, [
                E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('Cancel') ]),
                ' ',
                E('button', {
                    'class': 'cbi-button cbi-button-positive',
                    'click': ui.createHandlerFn(this, 'handleIgnore', alert.alert_type,
                        choice, subject)
                }, [ _('Ignore') ])
            ])
        ]);
    },

    /* Adds an ignore rule for the type @p type, with the subject @p subject if @p choice says
     * so. */
    handleIgnore(type, choice, subject) {
        const subjectArg = choice.value === 'subject' ? subject : undefined;

        return common.callIgnoreAdd(type, subjectArg).then(() => {
            ui.hideModal();
            return this.goTo(this.state, this.offset);
        }).catch(e => {
            ui.hideModal();
            common.notify(_('The ignore rule could not be added: %s').format(e.message || e),
                'danger');
        });
    },

    /* Deletes the ignore rule @p id. */
    handleDelete(id) {
        return callIgnoreDel(id).then(() => this.goTo(this.state, this.offset)).catch(e =>
            common.notify(_('The ignore rule could not be deleted: %s').format(e.message || e),
                'danger'));
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
