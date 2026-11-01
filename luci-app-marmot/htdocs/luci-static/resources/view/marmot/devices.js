'use strict';
'require view';
'require rpc';
'require poll';
'require ui';
'require uci';
'require marmot.common as common';

const PAGE_SIZE = 100;

/* The thresholds of the alert type device_traffic, which a device can set for itself: the name in
 * the daemon (the option of the module load_rules is "device_" and the name) and the title. */
const TRAFFIC_FIELDS = [
    [ 'download_info_mbps', _('Download info') ],
    [ 'download_warning_mbps', _('Download warning') ],
    [ 'download_critical_mbps', _('Download critical') ],
    [ 'upload_info_mbps', _('Upload info') ],
    [ 'upload_warning_mbps', _('Upload warning') ],
    [ 'upload_critical_mbps', _('Upload critical') ]
];

/* What a label of the observations of the operating system stands for, in words. */
const OS_LABELS = {
    windows_like: _('Windows'),
    linux_android_like: _('Linux or Android'),
    macos_ios_like: _('macOS or iOS'),
    windows: _('Windows'),
    linux: _('Linux'),
    android: _('Android'),
    ios: _('iOS'),
    macos: _('macOS'),
    debian: _('Debian'),
    ubuntu: _('Ubuntu'),
    raspbian: _('Raspbian'),
    freebsd: _('FreeBSD'),
    dropbear: _('Dropbear SSH (software)')
};

/* The sources of the observations of the operating system: the name in the daemon, the words
 * and the short words. */
const OS_SOURCES = [
    [ 'tcp', _('TCP/IP fingerprint'), _('TCP/IP') ],
    [ 'http', _('HTTP user agent'), _('HTTP') ],
    [ 'ssh', _('SSH banner'), _('SSH') ]
];

/* What a service type of a model of a device stands for, in words, for the key @p key. */
const MODEL_CONTEXTS = {
    '_device-info._tcp.local': _('device information'),
    '_airplay._tcp.local': _('AirPlay'),
    '_ipp._tcp.local': _('printer'),
    '_ipps._tcp.local': _('printer'),
    '_printer._tcp.local': _('printer')
};

const callDeviceSet = rpc.declare({
    object: 'marmot',
    method: 'device_set',
    params: [ 'mac', 'name', 'important', 'description' ].concat(
        TRAFFIC_FIELDS.map(([ field ]) => field)),
    reject: true
});

const callForgetDevice = rpc.declare({
    object: 'marmot',
    method: 'forget_device',
    params: [ 'mac' ],
    reject: true
});

/* Reads the table of vendors, which is null if it cannot be read. */
function loadVendors() {
    return fetch(L.resource('marmot/oui.json')).then(reply => reply.json()).catch(() => null);
}

/* Returns the name of the vendor of @p mac, or '' if it is not known. A randomized (locally
 * administered) address has none. */
function vendorOf(vendors, mac, randomized) {
    if (!vendors || randomized)
        return '';

    const index = vendors.p[mac.substring(0, 8).replace(/:/g, '').toLowerCase()];

    return index === undefined ? '' : vendors.v[index];
}

/* Returns the presence @p online (true, false or undefined) as text. */
function onlineText(online) {
    return online === undefined ? '-' : (online ? _('online') : _('offline'));
}

/* Returns the source @p source of a name as text. */
function sourceText(source) {
    return source === 'mdns' ? _('mDNS') : source;
}

/* Returns the text of the port or Wi-Fi network of a device in the list. */
function portText(device) {
    const port = device.attached ? device.attached.port : '';

    if (device.ssid)
        return port ? '%s (%s)'.format(device.ssid, port) : device.ssid;

    return common.orDash(port);
}

/* Returns the cells of a device of the list. */
function deviceCells(device, vendors) {
    const vendor = vendorOf(vendors, device.mac, device.randomized);
    const tags = [];

    if (device.important)
        tags.push(E('span', { 'class': 'label' }, [ _('important') ]), ' ');
    if (device.randomized)
        tags.push(E('span', { 'class': 'label' }, [ _('randomized') ]), ' ');
    if (device.first_seen > Date.now() / 1000 - 86400)
        tags.push(E('span', { 'class': 'label' }, [ _('new') ]));

    return [
        common.orDash(device.name),
        (device.addresses || []).join(', ') || '-',
        vendor ? '%s (%s)'.format(device.mac, vendor) : device.mac,
        portText(device),
        onlineText(device.now_online),
        E('span', {}, tags)
    ];
}

/* Returns a table of @p titles with a row for every item of @p items, made by @p toCells. */
function listTable(titles, items, toCells) {
    const table = common.makeTable(titles);

    common.fillTable(table, items.map(toCells), _('None'));

    return table;
}

/* Returns the rows of the history of a value as "value, first seen, last seen". */
function historyTable(items, valueOf) {
    return listTable([ _('Value'), _('First seen'), _('Last seen') ], items, item => [
        valueOf(item), common.formatTime(item.first), common.formatTime(item.last)
    ]);
}

/* Returns the change log @p log, which the daemon lists oldest first, newest first. */
function newestFirst(log) {
    return (log || []).slice().reverse();
}

/* Returns a table of the alerts of the device @p mac, which are its open alerts among @p open
 * and the others among the newest alerts @p recent. */
function alertTable(open, recent, mac) {
    const mine = open.concat(recent.filter(alert => !alert.open)).filter(alert =>
        alert.subject && alert.subject.kind === 'mac' && alert.subject.mac === mac);

    return listTable([ _('Type'), _('Summary'), _('Since'), _('State') ], mine, alert => [
        common.typeLabel(alert.alert_type),
        common.orDash(alert.summary),
        common.formatTime(alert.first),
        common.stateText(alert)
    ]);
}

/* Returns the global threshold @p field of the module load_rules as text, "off" if it is not set,
 * and "global" if the configuration cannot be read. */
function globalThreshold(field) {
    const value = uci.get('marmot', 'load_rules', 'device_' + field);

    if (uci.sections('marmot').length === 0)
        return _('global');

    return value || _('off');
}

/* Returns the inputs of the thresholds of the device with the annotation @p annotation, which
 * are disabled if @p readonly. */
function trafficInputs(annotation, readonly) {
    return TRAFFIC_FIELDS.map(([ field ]) => E('input', {
        'class': 'cbi-input-text',
        'type': 'number',
        'min': '1',
        'max': '100000',
        'style': 'width:8em',
        'value': annotation[field] || '',
        'placeholder': globalThreshold(field),
        'disabled': readonly ? true : null
    }));
}

/* Returns a section of the detail with the title @p title. */
function section(title, content) {
    return E('div', { 'class': 'cbi-section' }, [ E('h4', {}, [ title ]), content ]);
}

/* Returns the label @p label of an observation as words. */
function osLabelText(label) {
    return OS_LABELS[label] || label;
}

/* Returns the labels of the findings @p findings of a source, the most frequent first. */
function osLabels(findings) {
    return (findings.labels || []).slice().sort((a, b) => b.count - a.count);
}

/* Returns the details of the observations @p os of the operating system: a table over all the
 * sources, and the observations that matched nothing. */
function osDetails(os) {
    const table = common.makeTable([ _('What it looks like'), _('Seen by'), _('Matches'),
        _('Since'), _('Last seen') ]);
    const rows = [];
    const unmatched = [];

    for (const [ source, title, short ] of OS_SOURCES) {
        const findings = os[source];

        if (!findings)
            continue;

        for (const item of osLabels(findings))
            rows.push([ osLabelText(item.label), title, String(item.count),
                common.formatTime(item.first), common.formatTime(item.last) ]);
        if (findings.unmatched > 0)
            unmatched.push(_('%s %d since %s').format(short, findings.unmatched,
                common.formatTime(findings.since)));
    }

    common.fillTable(table, rows, _('None'));

    return E('div', { 'style': 'display:none' }, [
        table,
        unmatched.length ? E('p', {}, [ _('Not recognised: %s').format(unmatched.join(', ')) ])
            : '',
        E('p', {}, [ _('Guesses from network traffic. The sources can disagree.') ])
    ]);
}

/* Returns the cell of the operating system of a device from the observations @p os: the most
 * frequent label of every source, and a button that shows the details. */
function osCell(os) {
    const summary = [];

    for (const [ source, , short ] of OS_SOURCES) {
        const labels = os[source] ? osLabels(os[source]) : [];

        if (labels.length > 0)
            summary.push('%s (%s)'.format(osLabelText(labels[0].label), short));
    }

    const details = osDetails(os);
    const button = E('button', { 'class': 'cbi-button' }, [ _('Details') ]);

    button.addEventListener('click', () => {
        const hidden = details.style.display === 'none';

        details.style.display = hidden ? '' : 'none';
        button.textContent = hidden ? _('Hide details') : _('Details');
    });

    return E('div', {}, [
        E('span', {}, [ summary.length ? summary.join(' \u00b7 ') : _('Not recognised') ]),
        ' ',
        E('span', { 'class': 'label' }, [ _('experimental') ]),
        ' ',
        button,
        details
    ]);
}

/* Returns the model @p model of a device as text, with what it was announced for. */
function modelText(model) {
    const context = MODEL_CONTEXTS[model.service];

    return context ? '%s (%s)'.format(model.text, context) : '%s (%s)'.format(model.text,
        model.service);
}

/* Returns the cell of the peer @p peer in the statistics: its address, and below it the names
 * that the device used for it. */
function peerCell(peer) {
    return E('div', {}, [ peer.ip ].concat((peer.names || []).length > 0 ?
        [ E('br'), E('small', {}, [ peer.names.join(', ') ]) ] : []));
}

/* Returns the cells of the bytes and records of @p item of the statistics. */
function trafficCells(item) {
    return [ common.formatBytes(item.sent), common.formatBytes(item.received),
        String(item.records) ];
}

/* Returns the content of the section of the flow statistics @p stats, which may be missing.
 * @p onDetails is called by the button that opens the details of the hours. */
function flowStatsContent(stats, onDetails) {
    if (!stats)
        return E('p', {}, [ _('No flow statistics are kept for this device. Statistics are kept for at most 64 active devices at a time.') ]);

    const titles = [ _('Sent'), _('Received'), _('Flow records') ];
    const totals = (title, item) => {
        const total = item || {};

        return [ title, String(total.records || 0), common.formatBytes(total.sent),
            common.formatBytes(total.received) ];
    };

    return E('div', {}, [
        E('p', {}, [ _('Last 24 hours, since %s. Approximate.').format(
            common.formatTime(stats.since)) ]),
        listTable([ _('Where the peer is'), _('Flow records'), _('Sent'), _('Received') ],
            [ [ _('Inside the monitored networks'), stats.inside ],
                [ _('Outside the monitored networks'), stats.outside ] ],
            ([ title, total ]) => totals(title, total)),
        E('h5', {}, [ _('Peers') ]),
        listTable([ _('Peer') ].concat(titles), stats.peers || [],
            peer => [ peerCell(peer) ].concat(trafficCells(peer))),
        E('h5', {}, [ _('Services') ]),
        listTable([ _('Service') ].concat(titles), stats.services || [],
            item => [ '%s %d'.format(String(item.protocol).toUpperCase(), item.port) ]
                .concat(trafficCells(item))),
        E('p', {}, [ _('Sent and received count only while the peer or service was tracked. A flow record is not one connection.') ]),
        E('button', { 'class': 'cbi-button', 'click': onDetails }, [
            _('Details of the last 24 hours') ])
    ]);
}

/* The series of the chart of the hours: the table of the totals, the member of the hour, the
 * words and the color. */
const HOUR_SERIES = [
    [ 'inside', 'sent', _('Sent, inside'), '#0066ff' ],
    [ 'inside', 'received', _('Received, inside'), '#00aa00' ],
    [ 'outside', 'sent', _('Sent, outside'), '#ee7700' ],
    [ 'outside', 'received', _('Received, outside'), '#9933cc' ]
];

/* Returns a chart of the exact totals of the hours @p hours (newest first) in bytes, from the
 * oldest of them up to the hour @p current, with 0 for an hour in between that has no data. */
function hoursChart(hours, current) {
    const count = Math.round((current - hours[hours.length - 1].start) / 3600) + 1;
    const lines = HOUR_SERIES.map(([ where, what, , color ]) => {
        const points = [];

        for (let age = count - 1; age >= 0; age--)
            points.push([ current - age * 3600, 0 ]);
        for (const hour of hours) {
            const index = count - 1 - Math.round((current - hour.start) / 3600);

            if (index >= 0 && index < points.length)
                points[index][1] = (hour[where] || {})[what] || 0;
        }

        return { points, color };
    });

    return E('div', {}, [
        common.chart(lines, v => common.formatBytes(v)),
        E('div', {}, HOUR_SERIES.flatMap(([ , , title, color ]) => [
            E('strong', { 'style': 'border-bottom:2px solid ' + color }, [ title ]), ' ' ]))
    ]);
}

/* Returns the label of the hour @p hour in the list of hours: its time range, and the word
 * "current" for the hour that starts at @p current. */
function hourLabel(hour, current) {
    const range = '%s\u2013%s'.format(common.formatClock(hour.start),
        common.formatClock(hour.start + 3600));

    return hour.start === current ? _('%s (current)').format(range) : range;
}

/* Returns the heading @p title of a table of an hour, with the note that the entries with at most
 * the bound @p bound (bytes, or undefined if the table was not full) may be missing. */
function hourHeading(title, note, bound) {
    return E('h5', {}, [ title ].concat(bound === undefined ? [] :
        [ ' ', E('small', {}, [ note.format(common.formatBytes(bound)) ]) ]));
}

/* Returns the cells of the bytes and the counters of the Space-Saving of @p item. */
function hourCells(item) {
    return trafficCells(item).concat([ common.formatBytes(item.estimate),
        common.formatBytes(item.error) ]);
}

/* Returns the peers and services of the hour @p hour. */
function hourDetails(hour) {
    const counters = [ _('Sent'), _('Received'), _('Flow records'), _('Estimate'), _('Error') ];

    return E('div', {}, [
        hourHeading(_('Peers'), _('Peers with at most %s may be missing from this hour.'),
            hour.peers_min_estimate),
        listTable([ _('Peer IP'), _('Location') ].concat(counters), hour.peers || [],
            peer => [ peer.ip, peer.location === 'inside' ? _('Inside') : _('Outside') ]
                .concat(hourCells(peer))),
        hourHeading(_('Services'), _('Services with at most %s may be missing from this hour.'),
            hour.services_min_estimate),
        listTable([ _('Service') ].concat(counters), hour.services || [],
            item => [ '%s %d'.format(String(item.protocol).toUpperCase(), item.port) ]
                .concat(hourCells(item)))
    ]);
}

/* Returns the content of the dialog of the hours @p hours (newest first), where @p current is
 * the start of the hour that is running, with the buttons @p buttons. */
function hoursContent(hours, current, buttons) {
    if (hours.length === 0)
        return [ E('p', {}, [ _('No flows were counted for this device in the last 24 hours.') ]),
            buttons ];

    const detail = E('div');
    const select = E('select', { 'class': 'cbi-input-select' }, hours.map((hour, index) =>
        E('option', { 'value': String(index) }, [ hourLabel(hour, current) ])));
    const show = () => detail.replaceChildren(hourDetails(hours[Number(select.value)]));

    select.addEventListener('change', show);
    show();

    return [
        E('p', {}, [ _('Exact totals per hour. The hours count from the start of the router, so they are not round hours of the clock.') ]),
        hoursChart(hours, current),
        E('div', { 'class': 'cbi-section' }, [ E('label', {}, [ _('Hour') ]), ' ', select ]),
        detail,
        E('p', {}, [ _('Estimate is the most bytes (sent and received) that an entry can stand for. Error: up to this many of these bytes may belong to peers or services that were dropped from the table to make room. Sent and received count only while the entry was tracked. An hour without data had no flow records. Hours before the device got statistics, before the module started or older than 24 hours are not shown.') ]),
        buttons
    ];
}

return view.extend({
    offset: 0,

    load() {
        return Promise.all([ common.callDevices(0, PAGE_SIZE), loadVendors(),
            L.resolveDefault(uci.load('marmot'), null) ]);
    },

    render([ list, vendors ]) {
        this.vendors = vendors;
        this.readonly = !L.hasViewPermission();
        this.table = common.makeTable([ _('Name'), _('IP address'), _('MAC address'),
            _('Port or Wi-Fi'), _('State'), _('Tags') ]);
        this.pager = E('div', { 'class': 'cbi-page-actions' });

        this.update(list);

        poll.add(() => this.goTo(this.offset), 10);

        return E('div', {}, [
            E('h2', {}, [ _('Devices') ]),
            E('div', { 'class': 'cbi-section' }, [ this.table, this.pager ])
        ]);
    },

    /* Shows the page @p list of devices and the buttons to move between the pages. */
    update(list) {
        this.total = list.total || 0;
        this.offset = list.offset || 0;

        common.fillTable(this.table, (list.devices || []).map(device => ({
            cells: deviceCells(device, this.vendors),
            onclick: () => this.showDevice(device)
        })), _('No devices yet'));

        common.fillPager(this.pager, this.offset, this.total, PAGE_SIZE,
            offset => this.goTo(offset));
    },

    /* Shows the page that starts at @p offset. */
    goTo(offset) {
        return common.callDevices(offset, PAGE_SIZE).then(list => this.update(list));
    },

    /* Shows the details of the device of the list row @p row in a dialog. */
    async showDevice(row) {
        const mac = row.mac;
        const device = await common.callDevice(mac);
        const annotation = device.annotation || {};
        const vendor = vendorOf(this.vendors, mac, row.randomized);
        const [ rx, tx, open, recent, status ] = await Promise.all([
            common.getSeries('traffic', mac + '/rx', 86400, 360),
            common.getSeries('traffic', mac + '/tx', 86400, 360),
            L.resolveDefault(common.callAlerts('open', 0, 100), {}),
            L.resolveDefault(common.callAlerts('all', 0, 100), {}),
            L.resolveDefault(common.callStatus(), {})
        ]);

        const name = E('input', {
            'class': 'cbi-input-text',
            'type': 'text',
            'maxlength': '64',
            'value': annotation.name || '',
            'disabled': this.readonly ? true : null
        });
        const description = E('input', {
            'class': 'cbi-input-text',
            'type': 'text',
            'maxlength': '128',
            'value': annotation.description || '',
            'disabled': this.readonly ? true : null
        });
        const important = E('input', {
            'type': 'checkbox',
            'checked': annotation.important ? true : null,
            'disabled': this.readonly ? true : null
        });

        const traffic = trafficInputs(annotation, this.readonly);

        const flows = (status.modules || []).some(module => module.name === 'flows');
        const rows = [
            [ _('Name'), common.orDash(device.name) ],
            [ _('MAC address'), vendor ? '%s (%s)'.format(mac, vendor) : mac ],
            [ _('State'), onlineText(device.now_online) ],
            [ _('First seen'), common.formatTime(device.first_seen) ],
            [ _('Last seen'), common.formatTime(device.last_seen) ],
            [ _('Client ID'), common.orDash(device.client_id) ]
        ];

        if (device.lease)
            rows.push([ _('Lease'), _('%s until %s').format(device.lease.ip,
                common.formatTime(device.lease.expires)) ]);
        if (device.wifi)
            rows.push([ _('Wi-Fi'), _('%s, %d dBm, %d Mbit/s').format(
                common.orDash(device.wifi.ssid), device.wifi.signal_dbm,
                Math.round(device.wifi.rate_kbps / 1000)) ]);

        if (flows) {
            if (device.os)
                rows.push([ _('Operating system'), osCell(device.os) ]);
            for (const model of device.models || [])
                rows.push([ _('Model'), modelText(model) ]);
        }

        const identity = E('table', { 'class': 'table' }, rows.map(([ title, value ]) =>
            E('tr', { 'class': 'tr' }, [
                E('td', { 'class': 'td left', 'width': '33%' }, [ title ]),
                E('td', { 'class': 'td left' }, [ value ])
            ])));

        const content = [
            identity,
            section(_('Names'), listTable([ _('Name'), _('Source') ], device.names || [],
                item => [ item.text, sourceText(item.source) ])),
            section(_('Addresses'), historyTable(device.addrs || [],
                item => item.owner ? _('%s (owner)').format(item.ip) : item.ip)),
            section(_('Leases'), historyTable(device.leases || [], item => item.ip)),
            section(_('Presence'), listTable([ _('State'), _('Since') ], newestFirst(device.online),
                item => [ onlineText(item.online), common.formatTime(item.since) ])),
            section(_('Ports'), listTable([ _('Port'), _('Since') ], newestFirst(device.attached),
                item => [ item.switch ? '%s / %s'.format(item.switch, item.port) : item.port,
                    common.formatTime(item.since) ]))
        ];

        if (flows) {
            content.push(section(_('Services'), listTable(
                [ _('Port'), _('Banner'), _('First seen'), _('Last seen') ], device.services || [],
                item => [ String(item.port), common.orDash(item.banner),
                    common.formatTime(item.first), common.formatTime(item.last) ])));
            content.push(section(_('Flow statistics'), flowStatsContent(
                ((device.modules || {}).flows || {}).stats, () => this.showFlowHours(row))));
        }

        content.push(section(_('Recent alerts'),
            alertTable(open.alerts || [], recent.alerts || [], mac)));

        if (rx || tx)
            content.push(section(_('Traffic of the last 24 hours'), common.trafficChart(rx, tx)));

        content.push(section(_('Notes'), E('div', {}, [
            E('div', {}, [ E('label', {}, [ _('Name') ]), ' ', name ]),
            E('div', {}, [ E('label', {}, [ _('Description') ]), ' ', description ]),
            E('div', {}, [ important, ' ', E('label', {}, [ _('Important') ]) ])
        ])));

        content.push(section(_('Traffic alerts'), E('div', {}, [
            E('p', {}, [ _('Rates in Mbit/s from which this device alerts, instead of the global ones. Leave a field empty to use the global value, shown in it. The rate is all the routed traffic of the device. To silence the device, ignore its alerts.') ]),
            E('table', { 'class': 'table' }, TRAFFIC_FIELDS.map(([ , title ], index) =>
                E('tr', { 'class': 'tr' }, [
                    E('td', { 'class': 'td left', 'width': '33%' }, [ title ]),
                    E('td', { 'class': 'td left' }, [ traffic[index] ])
                ])))
        ])));

        content.push(E('div', { 'class': 'right' }, [
            E('button', {
                'class': 'cbi-button',
                'disabled': this.readonly ? true : null,
                'click': () => this.confirmIgnore(mac)
            }, [ _('Ignore alerts') ]),
            ' ',
            E('button', {
                'class': 'cbi-button cbi-button-negative',
                'disabled': this.readonly ? true : null,
                'click': () => this.confirmForget(mac)
            }, [ _('Forget') ]),
            ' ',
            E('button', {
                'class': 'cbi-button cbi-button-positive',
                'disabled': this.readonly ? true : null,
                'click': ui.createHandlerFn(this, 'saveDevice', mac, name, important,
                    description, traffic)
            }, [ _('Save') ]),
            ' ',
            E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('Close') ])
        ]));

        ui.showModal([ device.name || mac ], content);
    },

    /* Replaces the dialog of the device of the list row @p row with the details of its flows of
     * the last 24 hours. */
    async showFlowHours(row) {
        let reply;

        try {
            reply = await common.callModuleDevice('flows', row.mac);
        } catch (e) {
            common.notify(_('The flow details could not be read: %s').format(e.message || e),
                'danger');
            return;
        }

        const buttons = E('div', { 'class': 'right' }, [
            E('button', { 'class': 'cbi-button', 'click': () => this.showDevice(row) },
                [ _('Back') ]),
            ' ',
            E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('Close') ])
        ]);

        ui.showModal([ _('Flows of %s').format(row.name || row.mac) ],
            hoursContent(reply.hours || [], reply.current, buttons));
    },

    /* Saves the name, the important flag, the description and the traffic thresholds @p traffic
     * (inputs) of the device @p mac. An empty threshold is sent as 0, which clears it. */
    saveDevice(mac, name, important, description, traffic) {
        const limits = traffic.map(input => input.value === '' ? 0 : Number(input.value));

        /* An empty field clears the threshold, a typed one must be from 1 to 100000. */
        if (traffic.some((input, i) => input.value !== '' &&
            (!Number.isInteger(limits[i]) || limits[i] < 1 || limits[i] > 100000)))
            return Promise.resolve(common.notify(
                _('A traffic threshold must be a whole number from 1 to 100000.'), 'danger'));

        return callDeviceSet(mac, name.value, important.checked, description.value,
            ...limits).then(() => {
            ui.hideModal();
            return this.goTo(this.offset);
        }).catch(e => common.notify(
            _('The device could not be changed: %s').format(e.message || e), 'danger'));
    },

    /* Asks before all alerts of the device @p mac are ignored. */
    confirmIgnore(mac) {
        ui.showModal([ _('Ignore alerts') ], [
            E('p', {}, [ _('Ignore all alerts of %s? The rule can be deleted in the alerts view.')
                .format(mac) ]),
            E('div', { 'class': 'right' }, [
                E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('Cancel') ]),
                ' ',
                E('button', {
                    'class': 'cbi-button cbi-button-positive',
                    'click': ui.createHandlerFn(this, 'handleIgnore', mac)
                }, [ _('Ignore') ])
            ])
        ]);
    },

    /* Ignores all alerts of the device @p mac. */
    handleIgnore(mac) {
        return common.callIgnoreAdd(undefined, { kind: 'mac', mac }).then(() => {
            ui.hideModal();
            common.notify(
                _('The alerts of %s are ignored.').format(mac), 'info');
        }).catch(e => {
            ui.hideModal();
            common.notify(_('The ignore rule could not be added: %s').format(e.message || e),
                'danger');
        });
    },

    /* Asks before the device @p mac is forgotten. */
    confirmForget(mac) {
        ui.showModal([ _('Forget device') ], [
            E('p', {}, [ _('Remove %s with its name and notes? It is added again when it is seen.')
                .format(mac) ]),
            E('div', { 'class': 'right' }, [
                E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('Cancel') ]),
                ' ',
                E('button', {
                    'class': 'cbi-button cbi-button-negative',
                    'click': ui.createHandlerFn(this, 'handleForget', mac)
                }, [ _('Forget') ])
            ])
        ]);
    },

    /* Forgets the device @p mac. */
    handleForget(mac) {
        return callForgetDevice(mac).then(() => {
            ui.hideModal();
            return this.goTo(this.offset);
        }).catch(e => {
            ui.hideModal();
            common.notify(_('The device could not be forgotten: %s').format(e.message || e),
                'danger');
        });
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
