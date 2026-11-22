'use strict';
'require view';
'require poll';
'require marmot.api as api';
'require marmot.alerts as alerts';
'require marmot.chart as chart';
'require marmot.elements as elements';
'require marmot.format as format';

const PAGE_SIZE = 100;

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
    const cell = [ elements.portLink(port.switch, port.port, port.port) ];

    for (const alert of marks || [])
        cell.push(' ', E('span', { 'title': alert.summary }, [
            elements.badge(alerts.severityKind(alert.severity),
                '%s: %s'.format(alerts.typeLabel(alert.alert_type), alert.summary))
        ]));

    return E('span', {}, cell);
}

/* Returns the periods in which the up log @p log (oldest first) of an interface says that it was
 * down, newest first, as { start, seconds }. The last period has no seconds if it is not over. */
function outagesOf(log) {
    const outages = [];

    log.forEach((entry, i) => {
        if (entry.up)
            return;

        const next = log[i + 1];

        outages.push({ start: entry.since, seconds: next ? next.since - entry.since : null });
    });

    return outages.reverse();
}

/* Returns the duration of the outage @p outage, with a badge while it is not over. It lasts until
 * now while the interface is down now (@p upNow is false). While the state is unknown it lasts
 * until the last report @p lastSeen, after which nothing is known. */
function outageDuration(outage, upNow, lastSeen, now) {
    if (outage.seconds !== null)
        return format.formatDuration(outage.seconds);

    if (upNow === false)
        return E('span', {}, [ format.formatDuration(now - outage.start), ' ',
            elements.badge('danger', _('still down')) ]);

    return E('span', {}, [ format.formatDuration((lastSeen || outage.start) - outage.start), ' ',
        elements.badge('muted', _('last seen down')) ]);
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
        return chart.load().then(() => Promise.all([
            L.resolveDefault(loadPorts(), {}),
            L.resolveDefault(api.callAlerts('open', 0, 100), {}),
            L.resolveDefault(api.callAlerts('all', 0, 100), {}),
            L.resolveDefault(api.callStatus(), {})
        ]));
    },

    render(data) {
        this.content = E('div', {});
        this.wan_timeline = chart.timeline();
        this.outage_table = elements.makeTable([ _('Down since'), _('Duration') ]);
        this.notice = E('div');
        this.wan = E('div', { 'class': 'cbi-section' }, [
            E('h3', {}, [ _('WAN interface history') ]),
            this.wan_timeline.el,
            this.outage_table,
            E('p', {}, [ _('This is the up/down log of the interface. The "WAN down" alert also checks the carrier of the WAN port and keeps an outage open across short recoveries, so the two can differ.') ])
        ]);
        this.update(data);

        poll.add(() => this.load().then(next => this.update(next)), 10);

        return E('div', {}, [ E('h2', {}, [ _('Ports') ]), this.notice, this.content,
            this.wan ]);
    },

    /* Shows the history of the WAN interface of the interfaces @p interfaces, which is the network
     * of the status @p status, or hides it if there is none. */
    updateWan(interfaces, status) {
        const wan_name = ((status.config || {}).wan_interface) || 'wan';
        const wan = interfaces.find(item => item.network === wan_name);

        this.wan.hidden = !wan;
        if (!wan)
            return;

        const now = Date.now() / 1000;
        const log = wan.up || [];
        const first = Math.min(now - 60, ...log.map(entry => entry.since));

        this.wan_timeline.setData([ { label: _('WAN'), intervals: chart.intervals(log,
            entry => entry.up ? 'ok' : 'danger', entry => entry.up ? _('up') : _('down'),
            wan.up_now !== undefined, wan.last_seen || 0, now) } ], first, now);

        elements.fillTable(this.outage_table, outagesOf(log).slice(0, 10).map(outage => [
            format.formatTime(outage.start),
            outageDuration(outage, wan.up_now, wan.last_seen, now)
        ]), _('No outages'));
    },

    /* Shows the ports, by switch, with the alerts that mark them. */
    update([ reply, open, recent, status ]) {
        this.notice.replaceChildren(status.version ? '' :
            E('div', { 'class': 'alert-message warning' }, [ _('Marmot is unavailable.') ]));
        this.updateWan(reply.interfaces || [], status);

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
                    elements.linkBadge(port.link_now),
                    speedText(port),
                    format.orDash(port.link_now ? port.link_now.duplex : ''),
                    '%d / %d'.format(port.counters.rx_errors, port.counters.tx_errors),
                    devicesText(port.devices)
                ].concat(switchId ? [ format.orDash(port.neighbor) ] : []),
                onclick: () => location.assign(elements.portUrl(port.switch, port.port))
            })), _('No ports'));

            const title = switchId ? _('Switch %s').format(switchId) : _('Router ports');
            const heading = switchId && switches[switchId]
                ? switchHeading(switches[switchId], unreachable.has(switchId), groups[switchId])
                : [ E('h3', {}, [ title ]) ];

            sections.push(E('div', { 'class': 'cbi-section' }, heading.concat([ table ])));
        }

        if (sections.length === 0 && status.version)
            sections.push(E('em', {}, [ _('No ports yet') ]));

        this.content.replaceChildren(...sections);
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
