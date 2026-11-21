'use strict';
'require view';
'require poll';
'require ui';
'require marmot.api as api';
'require marmot.alerts as alerts';
'require marmot.chart as chart';
'require marmot.elements as elements';
'require marmot.format as format';

const PAGE_SIZE = 100;

/* Returns the state of the link of @p port as text. */
function linkText(port) {
    if (!port.link_now)
        return '-';

    return port.link_now.carrier ? _('up') : _('down');
}

/* Returns the speed of @p port as text. */
function speedText(port) {
    const speed = port.link_now && port.link_now.carrier ? port.link_now.speed_mbps : 0;

    return speed ? _('%d Mbit/s').format(speed) : '-';
}

/* Returns the names of the devices @p devices as text, the first five. */
function devicesText(devices) {
    if (devices.length === 0)
        return '-';

    const names = devices.slice(0, 5).map(device => device.name || device.mac);

    return devices.length > 5 ? _('%s and %d more').format(names.join(', '), devices.length - 5)
        : names.join(', ');
}

/* Returns the alerts that mark a port, by "switch/port". These are the open alerts @p open and
 * the events of the last 24 hours among the newest alerts @p recent. */
function portAlerts(open, recent) {
    const marks = {};
    const since = Date.now() / 1000 - 86400;
    const marking = open.concat(recent.filter(alert =>
        !alert.open && !alert.resolved && alert.last > since));

    for (const alert of marking) {
        const subject = alert.subject || {};
        const key = subject.switch + '/' + subject.port;

        if (subject.kind === 'port')
            (marks[key] = marks[key] || []).push(alert);
    }

    return marks;
}

/* Returns the ids of the switches that an open alert of @p open says do not answer. */
function unreachableSwitches(open) {
    const ids = new Set();

    for (const alert of open)
        if (alert.alert_type === 'switch_unreachable' && alert.subject &&
            alert.subject.kind === 'switch')
            ids.add(alert.subject.switch);

    return ids;
}

/* Returns the heading of the switch @p info ({ id, address, name }) with the label that tells
 * whether it is @p unreachable, and a line of its address and of the newest report of its ports
 * @p ports. The name, like the address, is what the switch said, so it is only set as text. */
function switchHeading(info, unreachable, ports) {
    const title = info.name ? '%s (%s)'.format(info.name, info.id) : info.id;
    const last = Math.max(0, ...ports.map(port => port.last_seen || 0));

    return [
        E('h3', {}, [
            _('Switch %s').format(title),
            unreachable ? ' ' : '',
            unreachable ? elements.badge('danger', _('Unreachable')) : ''
        ]),
        E('p', {}, [
            _('Address %s').format(info.address),
            ', ',
            last ? _('last report %s').format(format.formatTime(last)) : _('no report yet')
        ])
    ];
}

/* Returns the cell of the port @p port, with a mark for each of its alerts @p marks. The
 * summary comes from the network, so it is only set as text. */
function portCell(port, marks) {
    const cell = [ port.port ];

    for (const alert of marks || [])
        cell.push(' ', E('span', { 'title': alert.summary }, [
            elements.badge(alerts.severityKind(alert.severity),
                '%s: %s'.format(alerts.typeLabel(alert.alert_type), alert.summary))
        ]));

    return E('span', {}, cell);
}

/* Returns the reply of the first page of the ports, with the ports of all the pages. The
 * switches and the interfaces are those of the first page. */
async function loadPorts() {
    const reply = await api.callPorts(0, PAGE_SIZE);
    const pages = [];

    for (let offset = PAGE_SIZE; offset < (reply.total || 0); offset += PAGE_SIZE)
        pages.push(api.callPorts(offset, PAGE_SIZE));

    for (const next of await Promise.all(pages))
        reply.ports = (reply.ports || []).concat(next.ports || []);

    return reply;
}

return view.extend({
    load() {
        return Promise.all([
            loadPorts(),
            L.resolveDefault(api.callAlerts('open', 0, 100), {}),
            L.resolveDefault(api.callAlerts('all', 0, 100), {})
        ]);
    },

    render(data) {
        this.content = E('div', {});
        this.update(data);

        poll.add(() => this.load().then(next => this.update(next)), 10);

        return E('div', {}, [ E('h2', {}, [ _('Ports') ]), this.content ]);
    },

    /* Shows the ports, by switch, with the alerts that mark them. */
    update([ reply, open, recent ]) {
        const marks = portAlerts(open.alerts || [], recent.alerts || []);
        const unreachable = unreachableSwitches(open.alerts || []);
        const switches = Object.create(null);
        const groups = Object.create(null);

        for (const info of reply.switches || [])
            switches[info.id] = info;

        for (const port of reply.ports || [])
            (groups[port.switch] = groups[port.switch] || []).push(port);

        // A switch has its section as soon as it is known, before it reported a port.
        for (const id of Object.keys(switches))
            groups[id] = groups[id] || [];

        const sections = [];

        for (const switchId of Object.keys(groups).sort()) {
            const titles = [ _('Port'), _('Link'), _('Speed'), _('Duplex'), _('Errors'),
                _('Devices') ];

            if (switchId)
                titles.push(_('Neighbor'));

            const table = elements.makeTable(titles);

            elements.fillTable(table, groups[switchId].map(port => ({
                cells: [
                    portCell(port, marks[port.switch + '/' + port.port]),
                    linkText(port),
                    speedText(port),
                    format.orDash(port.link_now ? port.link_now.duplex : ''),
                    '%d / %d'.format(port.counters.rx_errors, port.counters.tx_errors),
                    devicesText(port.devices)
                ].concat(switchId ? [ format.orDash(port.neighbor) ] : []),
                onclick: () => this.showPort(port)
            })), _('No ports'));

            const title = switchId ? _('Switch %s').format(switchId) : _('Router ports');
            const heading = switchId && switches[switchId]
                ? switchHeading(switches[switchId], unreachable.has(switchId), groups[switchId])
                : [ E('h3', {}, [ title ]) ];

            sections.push(E('div', { 'class': 'cbi-section' }, heading.concat([ table ])));
        }

        if (sections.length === 0)
            sections.push(E('em', {}, [ _('No ports yet') ]));

        this.content.replaceChildren(...sections);
    },

    /* Shows the link history and the traffic of @p port in a dialog. */
    async showPort(port) {
        const content = [];

        await chart.load();

        const history = (port.link || []).slice().reverse();

        content.push(E('div', { 'class': 'cbi-section' }, [
            E('h4', {}, [ _('Link changes') ]),
            this.linkTable(history)
        ]));

        const periods = [ [ 3600, _('Traffic of the last hour') ],
            [ 86400, _('Traffic of the last 24 hours') ] ];
        // The router ports are series of the module links, the ones of a switch of snmp.
        const module = port.switch ? 'snmp' : 'links';
        const id = port.switch ? port.switch + '/' + port.port : port.port;
        const series = await Promise.all(periods.flatMap(([ period ]) => [
            api.getSeries(module, id + '/rx', period, 120),
            api.getSeries(module, id + '/tx', period, 120)
        ]));

        periods.forEach(([ , title ], i) => {
            const rx = series[2 * i];
            const tx = series[2 * i + 1];

            if (rx || tx)
                content.push(E('div', { 'class': 'cbi-section' }, [
                    E('h4', {}, [ title ]), chart.trafficChart(rx, tx).el
                ]));
        });

        content.push(E('div', { 'class': 'right' }, [
            E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('Close') ])
        ]));

        ui.showModal([ port.port ], content);
    },

    /* Returns a table of the link changes @p entries, newest first. */
    linkTable(entries) {
        const table = elements.makeTable([ _('Link'), _('Speed'), _('Duplex'), _('Since') ]);

        elements.fillTable(table, entries.map(entry => [
            entry.carrier ? _('up') : _('down'),
            entry.speed_mbps ? _('%d Mbit/s').format(entry.speed_mbps) : '-',
            format.orDash(entry.duplex),
            format.formatTime(entry.since)
        ]), _('None'));

        return table;
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
