'use strict';
'require view';
'require poll';
'require ui';
'require marmot.api as api';
'require marmot.alerts as alerts';
'require marmot.elements as elements';
'require marmot.format as format';

const PAGE_SIZE = 25;

/* Returns the details of @p alert as lines of "name: value". The text comes from the network, so
 * it is only set as text. */
function detailsOf(alert) {
    const lines = [];

    for (const key of Object.keys(alert.details || {}))
        lines.push(E('div', {}, [ '%s: %s'.format(key, alert.details[key]) ]));

    return E('div', {}, lines.length ? lines : [ '-' ]);
}

return view.extend({
    state: 'open',
    offset: 0,

    load() {
        /* A link can ask for a filter, such as ?state=open. */
        const wanted = new URLSearchParams(location.search).get('state');

        if ([ 'open', 'resolved', 'all' ].includes(wanted))
            this.state = wanted;

        return this.read(this.state, 0);
    },

    render(data) {
        this.readonly = !L.hasViewPermission();
        this.table = elements.makeTable([ _('Severity'), _('Type'), _('Subject'), _('Summary'),
            _('Details'), _('First'), _('Last'), _('Count'), _('State'), '' ]);
        this.rules_table = elements.makeTable([ _('Type'), _('Subject'), '' ]);
        this.pager = E('div', { 'class': 'cbi-page-actions' });

        const filter = E('select', {
            'class': 'cbi-input-select',
            'change': ev => this.goTo(ev.target.value, 0)
        }, [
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
            api.callAlerts(state, offset, PAGE_SIZE),
            L.resolveDefault(api.callIgnoreList(), [])
        ]);
    },

    /* Shows the page @p list of alerts, the ignore rules @p rules and the buttons to move
     * between the pages. */
    update([ list, rules ]) {
        this.total = list.total || 0;
        this.offset = list.offset || 0;

        elements.fillTable(this.table, (list.alerts || []).map(alert => [
            alerts.severityLabel(alert),
            alerts.typeLabel(alert.alert_type),
            alerts.subjectText(alert.subject),
            format.orDash(alert.summary),
            detailsOf(alert),
            format.formatTime(alert.first),
            format.formatTime(alert.last),
            String(alert.count || 1),
            alerts.stateText(alert),
            E('span', {}, [
                alerts.disregardButton(alert, this.readonly,
                    () => this.goTo(this.state, this.offset)),
                ' ',
                E('button', {
                    'class': 'cbi-button',
                    'disabled': this.readonly ? true : null,
                    'click': () => this.showIgnore(alert)
                }, [ _('Ignore') ])
            ])
        ]), _('No alerts'));

        elements.fillTable(this.rules_table, rules.map(rule => [
            rule.alert_type ? alerts.typeLabel(rule.alert_type) : _('any type'),
            rule.subject ? alerts.subjectText(rule.subject) : _('any subject'),
            E('button', {
                'class': 'cbi-button cbi-button-negative',
                'disabled': this.readonly ? true : null,
                'click': ui.createHandlerFn(this, 'handleDelete', rule.id)
            }, [ _('Delete') ])
        ]), _('No ignore rules'));

        elements.fillPager(this.pager, this.offset, this.total, PAGE_SIZE,
            offset => this.goTo(this.state, offset));
    },

    /* Shows the page of the state @p state that starts at @p offset. */
    goTo(state, offset) {
        this.state = state;

        return this.read(state, offset).then(data => this.update(data));
    },

    /* Asks what the alert @p alert is to be ignored for. */
    showIgnore(alert) {
        const subject = alert.subject && alert.subject.kind !== 'none' ? alert.subject : null;
        const options = [];

        if (subject)
            options.push(E('option', { 'value': 'subject' }, [
                _('This type for %s').format(alerts.subjectText(subject))
            ]));
        options.push(E('option', { 'value': 'type' }, [ _('This type everywhere') ]));

        const choice = E('select', { 'class': 'cbi-input-select' }, options);

        ui.showModal(_('Ignore alerts'), [
            E('p', {}, [ _('Alerts of the type "%s" are no longer raised.')
                .format(alerts.typeLabel(alert.alert_type)) ]),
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

        return api.callIgnoreAdd(type, subjectArg).then(() => {
            ui.hideModal();
            return this.goTo(this.state, this.offset);
        }).catch(e => {
            ui.hideModal();
            elements.notify(_('The ignore rule could not be added: %s').format(e.message || e),
                'danger');
        });
    },

    /* Deletes the ignore rule @p id. */
    handleDelete(id) {
        return api.callIgnoreDel(id).then(() => this.goTo(this.state, this.offset)).catch(e =>
            elements.notify(_('The ignore rule could not be deleted: %s').format(e.message || e),
                'danger'));
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
