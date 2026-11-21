'use strict';
'require baseclass';
'require marmot.chart as chart';
'require marmot.elements as elements';
'require marmot.format as format';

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
 * and the short words. They are listed from the one that usually tells the most to the one that
 * tells the least: an SSH banner often names the distribution, a user agent the system and the
 * TCP/IP fingerprint only a family. */
const OS_SOURCES = [
    [ 'ssh', _('SSH banner'), _('SSH') ],
    [ 'http', _('HTTP user agent'), _('HTTP') ],
    [ 'tcp', _('TCP/IP fingerprint'), _('TCP/IP') ]
];

/* What a service type of a model of a device stands for, in words, for the key @p key. */
const MODEL_CONTEXTS = {
    '_device-info._tcp.local': _('device information'),
    '_airplay._tcp.local': _('AirPlay'),
    '_ipp._tcp.local': _('printer'),
    '_ipps._tcp.local': _('printer'),
    '_printer._tcp.local': _('printer')
};

/* Returns the label @p label of an observation as words. */
function osLabelText(label) {
    return format.ownValue(OS_LABELS, label) || label;
}

/* Returns the labels of the findings @p findings of a source, the most frequent first. */
function osLabels(findings) {
    return (findings.labels || []).slice().sort((a, b) => b.count - a.count);
}

/* Returns the details of the observations @p os of the operating system: a table over all the
 * sources, and the observations that matched nothing. */
function osDetails(os) {
    const table = elements.makeTable([ _('What it looks like'), _('Seen by'), _('Matches'),
        _('Since'), _('Last seen') ]);
    const rows = [];
    const unmatched = [];

    for (const [ source, title, short ] of OS_SOURCES) {
        const findings = os[source];

        if (!findings)
            continue;

        for (const item of osLabels(findings))
            rows.push([ osLabelText(item.label), title, String(item.count),
                format.formatTime(item.first), format.formatTime(item.last) ]);
        if (findings.unmatched > 0)
            unmatched.push(_('%s %d since %s').format(short, findings.unmatched,
                format.formatTime(findings.since)));
    }

    elements.fillTable(table, rows, _('None'));

    return E('div', { 'hidden': true }, [
        table,
        unmatched.length ? E('p', {}, [ _('Not recognised: %s').format(unmatched.join(', ')) ])
            : '',
        E('p', {}, [ _('Guesses from network traffic. The sources can disagree.') ])
    ]);
}

/* Returns the cell of the operating system of a device from the observations @p os: the most
 * frequent label of every source, and a button that shows the details. @p state ({ open }) keeps
 * whether the details are shown when the cell is made again. */
function osCell(os, state) {
    const summary = [];

    for (const [ source, , short ] of OS_SOURCES) {
        const labels = os[source] ? osLabels(os[source]) : [];

        if (labels.length > 0)
            summary.push('%s (%s)'.format(osLabelText(labels[0].label), short));
    }

    const details = osDetails(os);
    const button = E('button', { 'class': 'cbi-button' });
    const show = () => {
        details.hidden = !state.open;
        button.textContent = state.open ? _('Hide details') : _('Details');
    };

    button.addEventListener('click', () => {
        state.open = !state.open;
        show();
    });
    show();

    return E('div', {}, [
        E('span', {}, [ summary.length ? summary.join(' \u00b7 ') : _('Not recognised') ]),
        ' ',
        elements.badge('muted', _('experimental')),
        ' ',
        button,
        details
    ]);
}

/* Returns the model @p model of a device as text, with what it was announced for. */
function modelText(model) {
    const context = format.ownValue(MODEL_CONTEXTS, model.service);

    return context ? '%s (%s)'.format(model.text, context) : '%s (%s)'.format(model.text,
        model.service);
}

/* Returns the cell of the peer @p peer in the statistics: its address, and below it the names
 * that the device used for it. */
function peerCell(peer) {
    return E('div', {}, [ peer.ip ].concat((peer.names || []).length > 0 ?
        [ E('br'), E('small', {}, [ peer.names.join(', ') ]) ] : []));
}

/* The most rows of the tables of the peers and of the services. */
const ROWS_SHOWN = 10;

/* Returns the sums of the members of the totals @p where (inside or outside) of the hours
 * @p hours. */
function sumTotals(hours, where) {
    const sum = { records: 0, sent: 0, received: 0, packets_sent: 0, packets_received: 0 };

    for (const hour of hours)
        for (const key of Object.keys(sum))
            sum[key] += (hour[where] || {})[key] || 0;

    return sum;
}

/* Returns the rows of the table @p member (peers or services) of the hours @p hours, one for each
 * key made by @p keyOf, with the sums of sent, received and records. The estimate of a row is
 * the most bytes that it can stand for: what it counted, its errors in the hours that have it
 * and, for every hour that does not have it but has the bound @p bound (its table was full), that
 * bound. The error is the estimate less what it counted. The rows are the @p ROWS_SHOWN with the
 * highest estimates. */
function mergeRows(hours, member, keyOf, bound) {
    const rows = new Map();

    for (const hour of hours)
        for (const item of hour[member] || []) {
            const key = keyOf(item);
            const row = rows.get(key) || { item, sent: 0, received: 0, records: 0, errors: 0,
                seen: new Set() };

            row.sent += item.sent || 0;
            row.received += item.received || 0;
            row.records += item.records || 0;
            row.errors += item.error || 0;
            row.seen.add(hour.slot);
            rows.set(key, row);
        }

    for (const row of rows.values()) {
        const missing = hours.filter(hour => !row.seen.has(hour.slot) && hour[bound] !== undefined)
            .reduce((sum, hour) => sum + hour[bound], 0);
        const counted = row.sent + row.received;

        row.estimate = counted + row.errors + missing;
        row.error = row.estimate - counted;
    }

    return [ ...rows.values() ].sort((a, b) => b.estimate - a.estimate).slice(0, ROWS_SHOWN);
}

/* Returns the totals, the peers and the services of the hours @p hours (newest first, each with
 * its slot) that start at one of @p selected, or of all of them if that is empty. */
function mergeHours(hours, selected) {
    const chosen = selected.length > 0 ? hours.filter(hour => selected.includes(hour.slot))
        : hours;

    return {
        totals: { inside: sumTotals(chosen, 'inside'), outside: sumTotals(chosen, 'outside') },
        peers: mergeRows(chosen, 'peers', peer => peer.ip, 'peers_min_estimate'),
        services: mergeRows(chosen, 'services', item => item.protocol + '/' + item.port,
            'services_min_estimate')
    };
}

/* Returns the cells of the bytes and the counters of the row @p row of a merged table. */
function rowCells(row) {
    return [ format.formatBytes(row.sent), format.formatBytes(row.received), String(row.records),
        format.formatBytes(row.estimate), format.formatBytes(row.error) ];
}

/* Returns the table of the exact totals @p totals ({ inside, outside }). */
function totalsTable(totals) {
    return elements.listTable(
        [ _('Where the peer is'), _('Flows'), _('Sent'), _('Received'), _('Packets sent'),
            _('Packets received') ],
        [ [ _('Inside the monitored networks'), totals.inside ],
            [ _('Outside the monitored networks'), totals.outside ] ],
        ([ title, total ]) => [ title, String(total.records), format.formatBytes(total.sent),
            format.formatBytes(total.received), String(total.packets_sent),
            String(total.packets_received) ]);
}

/* Returns the tables of the merged hours @p merge, with the names @p names (by address) that the
 * device used for the peers. */
function statTables(merge, names) {
    const counters = [ _('Sent'), _('Received'), _('Flows'), _('Estimate'), _('Error') ];

    return [
        E('h5', {}, [ _('Totals') ]),
        totalsTable(merge.totals),
        E('h5', {}, [ _('Peers') ]),
        elements.listTable([ _('Peer'), _('Current location') ].concat(counters), merge.peers,
            row => [ peerCell({ ip: row.item.ip, names: names[row.item.ip] }),
                row.item.location === 'inside' ? _('Inside') : _('Outside') ]
                .concat(rowCells(row))),
        E('h5', {}, [ _('Services') ]),
        elements.listTable([ _('Service') ].concat(counters), merge.services,
            row => [ '%s %d'.format(String(row.item.protocol).toUpperCase(), row.item.port) ]
                .concat(rowCells(row)))
    ];
}

/* The series of the chart of the hours: the title, the member of the totals that is summed over
 * inside and outside, the scale and whether it shows at first. */
const HOUR_SERIES = [
    [ _('Bytes sent'), 'sent', 'bytes', true ],
    [ _('Bytes received'), 'received', 'bytes', true ],
    [ _('Packets sent'), 'packets_sent', 'packets', true ],
    [ _('Packets received'), 'packets_received', 'packets', true ],
    [ _('Flows'), 'records', 'flows', false ]
];

/* Returns the label of the hour that starts at @p start in the list of hours: its time range, and
 * the word "current" for the hour that starts at @p current. */
function hourLabel(start, current) {
    const range = '%s–%s'.format(format.formatClock(start), format.formatClock(start + 3600));

    return start === current ? _('%s (current)').format(range) : range;
}

/* Returns the hours @p hours of a reply, each with its slot: the start of the hour on the grid of
 * hours that ends with the hour @p current. */
function slotted(hours, current) {
    return hours.map(hour => Object.assign({}, hour,
        { slot: current - Math.round((current - hour.start) / 3600) * 3600 }));
}

/* Returns the starts of the hours on the grid from the oldest of @p hours up to @p current. */
function hourSlots(hours, current) {
    const first = Math.min(current, ...hours.map(hour => hour.slot));
    const slots = [];

    for (let start = first; start <= current; start += 3600)
        slots.push(start);

    return slots;
}

/* Returns the values of the series of the chart of the hours @p hours for each of the slots
 * @p slots, 0 where an hour has no data. */
function hourColumns(hours, slots) {
    return HOUR_SERIES.map(([ , member ]) => slots.map(slot => {
        const hour = hours.find(item => item.slot === slot);

        return hour ? ((hour.inside || {})[member] || 0) + ((hour.outside || {})[member] || 0) : 0;
    }));
}

/* Returns the names that the device used for the peers, by address, from the summary @p stats. */
function peerNames(stats) {
    const names = {};

    for (const peer of (stats || {}).peers || [])
        names[peer.ip] = peer.names;

    return names;
}

/* Returns the options of the chart of the hours, which calls @p onSelect with the selected
 * hours. */
function hourChartOptions(onSelect) {
    const bytes = v => format.formatBytes(v);
    const count = v => String(Math.round(v));

    return {
        series: HOUR_SERIES.map(([ label, , scale, shown ], i) => ({
            label,
            colorVar: '--marmot-series-' + (i + 1),
            scale,
            show: shown,
            value: scale === 'bytes' ? bytes : count
        })),
        scales: {
            bytes: { side: 'left', format: bytes },
            packets: { side: 'right', format: count },
            flows: { side: 'third', format: count }
        },
        select: { step: 3600, onSelect }
    };
}

/* Returns { el, update } of the statistics of the flows of a device by the hour. The chart of the
 * hours shows them and the user selects some by a click or a drag on it or by the two lists, and
 * the tables show the sums of the selected hours, or of all if none is selected. update(reply,
 * stats) shows the reply @p reply of the call module_device and the summary @p stats of the device
 * for the names of the peers. */
function hoursPanel() {
    const state = { hours: [], slots: [], selected: [], names: {} };
    const tables = E('div');
    const from = E('select', { 'class': 'cbi-input-select' });
    const to = E('select', { 'class': 'cbi-input-select' });
    const hourChart = chart.timeChart(hourChartOptions(starts => {
        state.selected = starts;
        show();
    }));
    const empty = E('p');
    const content = E('div', {}, [
        E('p', {}, [ _('Exact totals per hour. The hours count from the start of the router, so they are not round hours of the clock.') ]),
        E('div', { 'class': 'cbi-section' }, [
            E('label', {}, [ _('From') ]), ' ', from, ' ',
            E('label', {}, [ _('To') ]), ' ', to, ' ',
            E('button', { 'class': 'cbi-button', 'click': () => choose([]) },
                [ _('All hours') ])
        ]),
        hourChart.el,
        tables,
        E('p', {}, [ _('The peers and services are approximate: a peer or service that was in none of the selected hours\' tables can be missing. Sent and received count only while the row was tracked. Estimate is the most bytes that a row can stand for, Error how much of it may belong to others. The current location of a peer follows the monitored networks of now, while the totals keep where the traffic went when it was counted.') ])
    ]);

    /* Shows the selection in the two lists and the tables of the selected hours. */
    function show() {
        const selected = state.selected;

        from.value = String(selected.length > 0 ? selected[0] : state.slots[0]);
        to.value = String(selected.length > 0 ? selected[selected.length - 1]
            : state.slots[state.slots.length - 1]);
        tables.replaceChildren(...statTables(mergeHours(state.hours, selected), state.names));
    }

    /* Selects the hours @p starts, also on the chart. */
    function choose(starts) {
        state.selected = starts;
        hourChart.setSelection(starts);
        show();
    }

    /* Selects the hours from one list to the other, whichever comes first. */
    function pick() {
        const low = Math.min(Number(from.value), Number(to.value));
        const high = Math.max(Number(from.value), Number(to.value));

        choose(state.slots.filter(slot => slot >= low && slot <= high));
    }

    from.addEventListener('change', pick);
    to.addEventListener('change', pick);

    const el = E('div', { 'hidden': true }, [ empty, content ]);

    return {
        el,

        update(reply, stats) {
            const current = reply.current;
            const hours = slotted(reply.hours || [], current);
            const slots = hours.length > 0 ? hourSlots(hours, current) : [];

            el.hidden = false;
            empty.hidden = hours.length > 0;
            // Without the 24 h summary the device got no place among the tracked ones.
            empty.textContent = stats ? _('No flows were counted for this device in the last 24 hours.')
                : _('No flow statistics are kept for this device. Statistics are kept for at most 64 active devices at a time.');
            content.hidden = hours.length === 0;
            state.hours = hours;
            state.names = peerNames(stats);
            state.selected = state.selected.filter(slot => slots.includes(slot));

            if (slots.join() !== state.slots.join()) {
                const options = () => slots.map(slot =>
                    E('option', { 'value': String(slot) }, [ hourLabel(slot, current) ]));

                from.replaceChildren(...options());
                to.replaceChildren(...options());
            }
            state.slots = slots;

            hourChart.setData(slots, hourColumns(hours, slots));
            hourChart.setSelection(state.selected);
            show();
        }
    };
}

return baseclass.extend({
    osCell,
    modelText,
    mergeHours,
    hoursPanel
});
