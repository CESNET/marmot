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
     * others as resolved) and the ignore rules. Without the daemon the pages are null. */
    load() {
        const openOffset = this.openOffset;
        const pastOffset = this.pastOffset;

        return Promise.all([
            L.resolveDefault(api.callAlerts('open', openOffset, PAGE_SIZE), null),
            L.resolveDefault(api.callAlerts('resolved', pastOffset, PAGE_SIZE), null),
            L.resolveDefault(api.callIgnoreList(), [])
        ]).then(([ open, past, rules ]) => [ open, past, rules, openOffset, pastOffset ]);
    },

    render(data) {
        this.readonly = !L.hasViewPermission();
        this.notice = E('div');
        this.open_table = alerts.alertTable(OPEN_COLUMNS);
        this.open_pager = E('div', { 'class': 'cbi-page-actions marmot-pager' });
        this.past_table = alerts.alertTable(PAST_COLUMNS);
        this.past_pager = E('div', { 'class': 'cbi-page-actions marmot-pager' });
        this.rules_table = elements.makeTable([ _('Type'), _('Subject'), '' ]);

        this.update(data);

        poll.add(() => this.reload(), 10);

        return E('div', {}, [
            E('h2', {}, [ _('Alerts') ]),
            this.notice,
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

    /* Shows the pages @p open and @p past of alerts, the ignore rules @p rules and the buttons to
     * move between the pages. The pages are null while the daemon does not answer. */
    update([ open, past, rules, openOffset, pastOffset ]) {
        this.notice.replaceChildren(open === null || past === null
            ? E('div', { 'class': 'alert-message warning' }, [ _('Marmot is unavailable.') ]) : '');
        open = open || {};
        past = past || {};

        alerts.fillAlerts(this.open_table, OPEN_COLUMNS, open.alerts || [], _('No open alerts'), {
            actions: alert => E('span', {}, [
                alerts.disregardButton(alert, this.readonly, () => this.reload()),
                ' ',
                alerts.ignoreButton(alert, this.readonly, () => this.reload())
            ]),
            rowClass: alert => alerts.rowClass(alert)
        });

        alerts.fillAlerts(this.past_table, PAST_COLUMNS, past.alerts || [], _('No past alerts'), {
            actions: alert => alerts.ignoreButton(alert, this.readonly, () => this.reload())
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

    /* Deletes the ignore rule @p id. */
    handleDelete(id) {
        return api.callIgnoreDel(id).then(() => this.reload()).catch(e =>
            elements.notify(_('The ignore rule could not be deleted: %s').format(api.errorText(e)),
                'danger'));
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
