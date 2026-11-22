'use strict';
'require view';
'require poll';
'require marmot.api as api';
'require marmot.elements as elements';
'require marmot.format as format';
'require marmot.vendors as vendors';

const PAGE_SIZE = 100;

/* Returns the text of the port or Wi-Fi network of a device in the list. The port of a switch
 * comes with the switch. */
function portText(device) {
    const attached = device.attached || {};
    const port = attached.switch ? '%s / %s'.format(attached.switch, attached.port)
        : attached.port || '';

    if (device.ssid)
        return port ? '%s (%s)'.format(device.ssid, port) : device.ssid;

    return format.orDash(port);
}

/* Returns the cells of a device of the list. */
function deviceCells(device, shown) {
    const vendor = vendors.vendorOf(shown, device.mac, device.randomized);
    const tags = [];

    if (device.watched)
        tags.push(elements.badge('info', _('watched')), ' ');
    if (device.randomized)
        tags.push(elements.badge('muted', _('randomized')), ' ');
    if (device.first_seen > Date.now() / 1000 - 86400)
        tags.push(elements.badge('info', _('new')));

    return [
        elements.deviceLink(device.mac, format.orDash(device.name)),
        (device.addresses || []).join(', ') || '-',
        vendor ? '%s (%s)'.format(device.mac, vendor) : device.mac,
        portText(device),
        elements.presenceBadge(device.now_online, device.watched),
        E('span', {}, tags)
    ];
}

return view.extend({
    offset: 0,

    /* Reads the page of devices that starts at the offset, which is null while the daemon does
     * not answer. The table of vendors is read once. */
    load() {
        return Promise.all([ L.resolveDefault(api.callDevices(this.offset, PAGE_SIZE), null),
            this.vendors === undefined ? vendors.load() : this.vendors ]);
    },

    render(data) {
        this.vendors = data[1];
        this.table = elements.makeTable([ _('Name'), _('IP address'), _('MAC address'),
            _('Port or Wi-Fi'), _('State'), _('Tags') ]);
        this.pager = E('div', { 'class': 'cbi-page-actions marmot-pager' });
        this.notice = E('div');

        this.update(data);

        poll.add(() => this.load().then(next => this.update(next)), 10);

        return E('div', {}, [
            E('h2', {}, [ _('Devices') ]),
            this.notice,
            E('div', { 'class': 'cbi-section' }, [ this.table, this.pager ])
        ]);
    },

    /* Shows the page @p list of devices and the buttons to move between the pages. */
    update([ reply ]) {
        const list = reply || {};

        this.notice.replaceChildren(reply === null
            ? E('div', { 'class': 'alert-message warning' }, [ _('Marmot is unavailable.') ]) : '');
        this.total = list.total || 0;

        elements.fillTable(this.table, (list.devices || []).map(device => ({
            cells: deviceCells(device, this.vendors),
            onclick: () => location.assign(elements.deviceUrl(device.mac))
        })), _('No devices yet'));

        elements.fillPager(this.pager, this.offset, this.total, PAGE_SIZE,
            offset => this.goTo(offset));
    },

    /* Shows the page that starts at @p offset. */
    goTo(offset) {
        this.offset = offset;

        return this.load().then(data => this.update(data));
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
