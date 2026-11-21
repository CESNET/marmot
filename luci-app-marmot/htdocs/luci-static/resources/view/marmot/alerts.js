'use strict';
'require view';
'require poll';
'require ui';
'require marmot.api as api';
'require marmot.alerts as alerts';
'require marmot.elements as elements';

const PAGE_SIZE = 25;

/* The columns of the tables of the open and of the past alerts. */
const OPEN_COLUMNS = [ 'severity', 'type', 'subject', 'summary', 'details', 'since', 'last',
    'duration', 'count', 'state', 'actions' ];
const PAST_COLUMNS = [ 'severity', 'type', 'subject', 'summary', 'details', 'first', 'last',
    'duration', 'count', 'state', 'actions' ];

return view.extend({
    /* The offsets of the pages of the open and of the past alerts that are shown. */
    openOffset: 0,
    pastOffset: 0,

    /* Reads the page of the open alerts, the page of the past alerts (the daemon lists all the
     * others as resolved) and the ignore rules. */
    load() {
        const openOffset = this.openOffset;
        const pastOffset = this.pastOffset;

        return Promise.all([
            api.callAlerts('open', openOffset, PAGE_SIZE),
            api.callAlerts('resolved', pastOffset, PAGE_SIZE),
            L.resolveDefault(api.callIgnoreList(), [])
        ]).then(([ open, past, rules ]) => [ open, past, rules, openOffset, pastOffset ]);
    },

    render(data) {
        this.readonly = !L.hasViewPermission();
        this.open_table = alerts.alertTable(OPEN_COLUMNS);
        this.open_pager = E('div', { 'class': 'cbi-page-actions' });
        this.past_table = alerts.alertTable(PAST_COLUMNS);
        this.past_pager = E('div', { 'class': 'cbi-page-actions' });
        this.rules_table = elements.makeTable([ _('Type'), _('Subject'), '' ]);

        this.update(data);

        poll.add(() => this.reload(), 10);

        return E('div', {}, [
            E('h2', {}, [ _('Alerts') ]),
            E('div', { 'class': 'cbi-section' }, [
                E('h3', {}, [ _('Open alerts') ]), this.open_table, this.open_pager
            ]),
            E('div', { 'class': 'cbi-section' }, [
                E('h3', {}, [ _('Past alerts') ]), this.past_table, this.past_pager
            ]),
            E('div', { 'class': 'cbi-section' }, [
                E('h3', {}, [ _('Ignore rules') ]),
                this.rules_table
            ])
        ]);
    },

    /* Returns the button that asks what the alert @p alert is to be ignored for. */
    ignoreButton(alert) {
        return E('button', {
            'class': 'cbi-button',
            'disabled': this.readonly ? true : null,
            'click': () => this.showIgnore(alert)
        }, [ _('Ignore') ]);
    },

    /* Shows the pages @p open and @p past of alerts, the ignore rules @p rules and the buttons to
     * move between the pages. */
    update([ open, past, rules, openOffset, pastOffset ]) {
        alerts.fillAlerts(this.open_table, OPEN_COLUMNS, open.alerts || [], _('No open alerts'), {
            actions: alert => E('span', {}, [
                alerts.disregardButton(alert, this.readonly, () => this.reload()),
                ' ',
                this.ignoreButton(alert)
            ])
        });

        alerts.fillAlerts(this.past_table, PAST_COLUMNS, past.alerts || [], _('No past alerts'), {
            actions: alert => this.ignoreButton(alert)
        });

        elements.fillTable(this.rules_table, rules.map(rule => [
            rule.alert_type ? alerts.typeLabel(rule.alert_type) : _('any type'),
            rule.subject ? alerts.subjectText(rule.subject) : _('any subject'),
            E('button', {
                'class': 'cbi-button cbi-button-negative',
                'disabled': this.readonly ? true : null,
                'click': ui.createHandlerFn(this, 'handleDelete', rule.id)
            }, [ _('Delete') ])
        ]), _('No ignore rules'));

        elements.fillPager(this.open_pager, openOffset, open.total || 0, PAGE_SIZE, offset => {
            this.openOffset = offset;
            return this.reload();
        });
        elements.fillPager(this.past_pager, pastOffset, past.total || 0, PAGE_SIZE, offset => {
            this.pastOffset = offset;
            return this.reload();
        });
    },

    /* Reads and shows the pages again. */
    reload() {
        return this.load().then(data => this.update(data));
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
            return this.reload();
        }).catch(e => {
            ui.hideModal();
            elements.notify(_('The ignore rule could not be added: %s').format(e.message || e),
                'danger');
        });
    },

    /* Deletes the ignore rule @p id. */
    handleDelete(id) {
        return api.callIgnoreDel(id).then(() => this.reload()).catch(e =>
            elements.notify(_('The ignore rule could not be deleted: %s').format(e.message || e),
                'danger'));
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
