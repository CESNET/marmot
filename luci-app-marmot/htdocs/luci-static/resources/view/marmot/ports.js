'use strict';
'require view';
'require rpc';
'require poll';
'require ui';
'require marmot.common as common';

const PAGE_SIZE = 100;

const callPorts = rpc.declare({
    object: 'marmot',
    method: 'ports',
    params: [ 'offset', 'limit' ],
    expect: { ports: [] }
});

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

return view.extend({
    load() {
        return callPorts(0, PAGE_SIZE);
    },

    render(ports) {
        this.content = E('div', {});
        this.update(ports);

        poll.add(() => this.load().then(next => this.update(next)), 10);

        return E('div', {}, [ E('h2', {}, [ _('Ports') ]), this.content ]);
    },

    /* Shows the ports, by switch. */
    update(ports) {
        const groups = {};

        for (const port of ports)
            (groups[port.switch] = groups[port.switch] || []).push(port);

        const sections = [];

        for (const switchId of Object.keys(groups).sort()) {
            const table = common.makeTable([ _('Port'), _('Link'), _('Speed'), _('Duplex'),
                _('Errors'), _('Devices') ]);

            common.fillTable(table, groups[switchId].map(port => ({
                cells: [
                    port.port,
                    linkText(port),
                    speedText(port),
                    common.orDash(port.link_now ? port.link_now.duplex : ''),
                    '%d / %d'.format(port.counters.rx_errors, port.counters.tx_errors),
                    devicesText(port.devices)
                ],
                onclick: () => this.showPort(port)
            })), _('No ports'));

            sections.push(E('div', { 'class': 'cbi-section' }, [
                E('h3', {}, [ switchId ? _('Switch %s').format(switchId) : _('Router ports') ]),
                table
            ]));
        }

        if (sections.length === 0)
            sections.push(E('em', {}, [ _('No ports yet') ]));

        this.content.replaceChildren(...sections);
    },

    /* Shows the link history and the traffic of @p port in a dialog. */
    async showPort(port) {
        const content = [];
        const history = (port.link || []).slice().reverse();

        content.push(E('div', { 'class': 'cbi-section' }, [
            E('h4', {}, [ _('Link changes') ]),
            this.linkTable(history)
        ]));

        const periods = [ [ 3600, _('Traffic of the last hour') ],
            [ 86400, _('Traffic of the last 24 hours') ] ];
        const series = await Promise.all(periods.flatMap(([ period ]) => [
            common.getSeries('links', port.port + '/rx', period, 120),
            common.getSeries('links', port.port + '/tx', period, 120)
        ]));

        periods.forEach(([ , title ], i) => {
            const rx = series[2 * i];
            const tx = series[2 * i + 1];

            if (rx || tx)
                content.push(E('div', { 'class': 'cbi-section' }, [
                    E('h4', {}, [ title ]), common.trafficChart(rx, tx)
                ]));
        });

        content.push(E('div', { 'class': 'right' }, [
            E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('Close') ])
        ]));

        ui.showModal([ port.port ], content);
    },

    /* Returns a table of the link changes @p entries, newest first. */
    linkTable(entries) {
        const table = common.makeTable([ _('Link'), _('Speed'), _('Duplex'), _('Since') ]);

        common.fillTable(table, entries.map(entry => [
            entry.carrier ? _('up') : _('down'),
            entry.speed_mbps ? _('%d Mbit/s').format(entry.speed_mbps) : '-',
            common.orDash(entry.duplex),
            common.formatTime(entry.since)
        ]), _('None'));

        return table;
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
