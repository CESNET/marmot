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

/* Returns the cells of the bytes and records of @p item of the statistics. */
function trafficCells(item) {
    return [ format.formatBytes(item.sent), format.formatBytes(item.received),
        String(item.records) ];
}

/* Returns the table of the exact totals @p inside and @p outside the monitored networks, either
 * of which may be missing. */
function totalsTable(inside, outside) {
    return elements.listTable(
        [ _('Where the peer is'), _('Flow records'), _('Sent'), _('Received') ],
        [ [ _('Inside the monitored networks'), inside ],
            [ _('Outside the monitored networks'), outside ] ],
        ([ title, item ]) => {
            const total = item || {};

            return [ title, String(total.records || 0), format.formatBytes(total.sent),
                format.formatBytes(total.received) ];
        });
}

/* Returns the content of the section of the flow statistics @p stats, which may be missing.
 * @p onDetails is called by the button that opens the details of the hours. */
function flowStatsContent(stats, onDetails) {
    if (!stats)
        return E('p', {}, [ _('No flow statistics are kept for this device. Statistics are kept for at most 64 active devices at a time.') ]);

    const titles = [ _('Sent'), _('Received'), _('Flow records') ];

    return E('div', {}, [
        E('p', {}, [ _('Last 24 hours, since %s. Approximate.').format(
            format.formatTime(stats.since)) ]),
        totalsTable(stats.inside, stats.outside),
        E('h5', {}, [ _('Peers') ]),
        elements.listTable([ _('Peer') ].concat(titles), stats.peers || [],
            peer => [ peerCell(peer) ].concat(trafficCells(peer))),
        E('h5', {}, [ _('Services') ]),
        elements.listTable([ _('Service') ].concat(titles), stats.services || [],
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
        chart.chart(lines, v => format.formatBytes(v)),
        E('div', {}, HOUR_SERIES.flatMap(([ , , title, color ]) => [
            E('strong', { 'style': 'border-bottom:2px solid ' + color }, [ title ]), ' ' ]))
    ]);
}

/* Returns the label of the hour @p hour in the list of hours: its time range, and the word
 * "current" for the hour that starts at @p current. */
function hourLabel(hour, current) {
    const range = '%s\u2013%s'.format(format.formatClock(hour.start),
        format.formatClock(hour.start + 3600));

    return hour.start === current ? _('%s (current)').format(range) : range;
}

/* Returns the heading @p title of a table of an hour, with the note that the entries with at most
 * the bound @p bound (bytes, or undefined if the table was not full) may be missing. */
function hourHeading(title, note, bound) {
    return E('h5', {}, [ title ].concat(bound === undefined ? [] :
        [ ' ', E('small', {}, [ note.format(format.formatBytes(bound)) ]) ]));
}

/* Returns the cells of the bytes and the counters of the Space-Saving of @p item. */
function hourCells(item) {
    return trafficCells(item).concat([ format.formatBytes(item.estimate),
        format.formatBytes(item.error) ]);
}

/* Returns the exact totals, the peers and the services of the hour @p hour. */
function hourDetails(hour) {
    const counters = [ _('Sent'), _('Received'), _('Flow records'), _('Estimate'), _('Error') ];

    return E('div', {}, [
        E('h5', {}, [ _('Totals') ]),
        totalsTable(hour.inside, hour.outside),
        hourHeading(_('Peers'), _('Peers with at most %s may be missing from this hour.'),
            hour.peers_min_estimate),
        elements.listTable([ _('Peer IP'), _('Current location') ].concat(counters),
            hour.peers || [],
            peer => [ peer.ip, peer.location === 'inside' ? _('Inside') : _('Outside') ]
                .concat(hourCells(peer))),
        hourHeading(_('Services'), _('Services with at most %s may be missing from this hour.'),
            hour.services_min_estimate),
        elements.listTable([ _('Service') ].concat(counters), hour.services || [],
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
        E('p', {}, [ _('Estimate is the most bytes (sent and received) that an entry can stand for. Error: up to this many of these bytes may belong to peers or services that were dropped from the table to make room. Sent and received count only while the entry was tracked. The current location of a peer follows the monitored networks of now, while the totals keep where the traffic went when it was counted, so they can differ after the networks changed. An hour without data had no flow records. Hours before the device got statistics, before the module started or older than 24 hours are not shown.') ]),
        buttons
    ];
}

return baseclass.extend({
    osCell,
    modelText,
    flowStatsContent,
    hoursContent
});
