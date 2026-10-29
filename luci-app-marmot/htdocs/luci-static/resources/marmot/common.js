'use strict';
'require baseclass';
'require rpc';

const SVG_NS = 'http://www.w3.org/2000/svg';

const callMetrics = rpc.declare({
    object: 'marmot',
    method: 'metrics',
    params: [ 'module', 'series', 'period', 'points' ],
    expect: { '': {} },
    reject: true
});

const callStatus = rpc.declare({
    object: 'marmot',
    method: 'status',
    expect: { '': {} }
});

const callDevices = rpc.declare({
    object: 'marmot',
    method: 'devices',
    params: [ 'offset', 'limit' ],
    expect: { '': {} }
});

const callDevice = rpc.declare({
    object: 'marmot',
    method: 'device',
    params: [ 'mac' ],
    expect: { '': {} }
});

/* Returns an SVG element, with the attributes @p attrs and the children @p children (text
 * children become text nodes). */
function svg(name, attrs, children) {
    const el = document.createElementNS(SVG_NS, name);

    for (const key in attrs || {})
        el.setAttribute(key, attrs[key]);
    for (const child of children || [])
        el.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);

    return el;
}

/* Returns the first of 1, 2, 5 times a power of ten that is at least @p value. */
function niceCeil(value) {
    if (!(value > 0))
        return 1;

    const power = Math.pow(10, Math.floor(Math.log10(value)));

    for (const step of [ 1, 2, 5, 10 ])
        if (step * power >= value)
            return step * power;

    return 10 * power;
}

return baseclass.extend({
    callStatus,
    callDevices,
    callDevice,

    /* Returns @p value, or '-' if it is missing. */
    orDash(value) {
        return value === undefined || value === null || value === '' ? '-' : value;
    },

    /* Formats the epoch seconds @p seconds as a date and time of the browser. */
    formatTime(seconds) {
        return seconds ? new Date(seconds * 1000).toLocaleString() : '-';
    },

    /* Formats the epoch seconds @p seconds as a short date and time of the browser, for the
     * axis of a chart. */
    formatStamp(seconds) {
        return new Date(seconds * 1000).toLocaleString([], {
            day: 'numeric',
            month: 'short',
            hour: '2-digit',
            minute: '2-digit'
        });
    },

    /* Formats @p value (bytes per second) with a binary prefix, such as "1.5 KiB/s". */
    formatRate(value) {
        return '%1024.1mB/s'.format(value || 0);
    },

    /* Formats @p value (percent) without decimals. */
    formatPercent(value) {
        return '%d %%'.format(Math.round(value || 0));
    },

    /* Returns the series list of the module @p module, or null if the module does not answer
     * (it is not installed or not running). */
    listSeries(module) {
        return callMetrics(module).then(reply => reply.series || [], () => null);
    },

    /* Returns {id, step, points} of a series for the last @p period seconds, or null if the
     * series does not exist. */
    getSeries(module, id, period, points) {
        return callMetrics(module, id, period, points).then(reply => reply, () => null);
    },

    /* Returns a table with the header cells @p titles, for the rows to be added to. */
    makeTable(titles) {
        return E('table', { 'class': 'table' }, [
            E('tr', { 'class': 'tr table-titles' },
                titles.map(title => E('th', { 'class': 'th' }, [ title ])))
        ]);
    },

    /* Replaces the rows of @p table with @p rows, which are arrays of cells, or shows @p empty.
     * Every cell is passed to E() inside an array, so a string becomes a text node and network
     * text is never read as markup. A row may be given as { cells, onclick } to make it a
     * link. */
    fillTable(table, rows, empty) {
        while (table.rows.length > 1)
            table.deleteRow(1);

        if (rows.length === 0) {
            table.appendChild(E('tr', { 'class': 'tr placeholder' }, [
                E('td', { 'class': 'td', 'colspan': table.rows[0].cells.length }, [
                    E('em', {}, [ empty ])
                ])
            ]));
            return;
        }

        for (const row of rows) {
            const cells = Array.isArray(row) ? row : row.cells;
            const tr = E('tr', { 'class': 'tr' },
                cells.map(cell => E('td', { 'class': 'td' }, [ cell ])));

            if (!Array.isArray(row) && row.onclick) {
                tr.style.cursor = 'pointer';
                tr.addEventListener('click', row.onclick);
            }
            table.appendChild(tr);
        }
    },

    /* Returns a line chart of the series @p lines, which are { points: [[time, value], ...],
     * color } and share the time axis and the scale from 0 to a round maximum. @p unit formats
     * a value for the axis. The text takes the color of the theme. */
    chart(lines, unit) {
        const width = 600;
        const height = 160;
        const left = 64;
        const bottom = 20;
        const all = lines.flatMap(line => line.points);

        if (all.length < 2)
            return E('em', {}, [ _('No data yet') ]);

        const t0 = Math.min(...all.map(p => p[0]));
        const t1 = Math.max(...all.map(p => p[0]));
        const top = niceCeil(Math.max(...all.map(p => p[1])));
        const x = t => left + (t1 > t0 ? (t - t0) / (t1 - t0) : 0) * (width - left - 4);
        const y = v => 6 + (1 - v / top) * (height - bottom - 6);
        const grid = { stroke: 'currentColor', 'stroke-opacity': '0.25' };
        const label = { fill: 'currentColor', 'font-size': '11' };

        const parts = [
            svg('line', Object.assign({ x1: left, x2: width, y1: y(0), y2: y(0) }, grid)),
            svg('line', Object.assign({ x1: left, x2: width, y1: y(top), y2: y(top) }, grid)),
            svg('text', Object.assign({ x: left - 4, y: y(top) + 4, 'text-anchor': 'end' },
                label), [ unit(top) ]),
            svg('text', Object.assign({ x: left - 4, y: y(0) + 4, 'text-anchor': 'end' },
                label), [ unit(0) ]),
            svg('text', Object.assign({ x: left, y: height - 4 }, label),
                [ this.formatStamp(t0) ]),
            svg('text', Object.assign({ x: width - 4, y: height - 4, 'text-anchor': 'end' },
                label), [ this.formatStamp(t1) ])
        ];

        for (const line of lines)
            parts.push(svg('polyline', {
                points: line.points.map(p => '%.1f,%.1f'.format(x(p[0]), y(p[1]))).join(' '),
                fill: 'none',
                stroke: line.color,
                'stroke-width': '1.5'
            }));

        return svg('svg', {
            viewBox: '0 0 %d %d'.format(width, height),
            style: 'width:100%;max-width:' + width + 'px;height:auto'
        }, parts);
    },

    /* Returns a small line of @p points ([[time, value], ...]), scaled to its own range. */
    sparkline(points) {
        const width = 100;
        const height = 24;

        if (points.length < 2)
            return E('em', {}, [ '-' ]);

        const t0 = points[0][0];
        const t1 = points[points.length - 1][0];
        const lo = Math.min(...points.map(p => p[1]));
        const hi = Math.max(...points.map(p => p[1]));

        return svg('svg', {
            viewBox: '0 0 %d %d'.format(width, height),
            style: 'width:100px;height:24px;vertical-align:middle'
        }, [ svg('polyline', {
            points: points.map(p => '%.1f,%.1f'.format(
                t1 > t0 ? (p[0] - t0) / (t1 - t0) * width : 0,
                hi > lo ? 2 + (1 - (p[1] - lo) / (hi - lo)) * (height - 4) : height / 2
            )).join(' '),
            fill: 'none',
            stroke: 'currentColor',
            'stroke-width': '1.5'
        }) ]);
    },

    /* Returns a chart of the rx (blue) and tx (green) series with a legend. @p rx and @p tx
     * are replies of getSeries(), or null. */
    trafficChart(rx, tx) {
        const blue = '#0066ff';
        const green = '#00aa00';

        return E('div', {}, [
            this.chart([
                { points: rx ? rx.points : [], color: blue },
                { points: tx ? tx.points : [], color: green }
            ], v => this.formatRate(v)),
            E('div', {}, [
                E('strong', { 'style': 'border-bottom:2px solid ' + blue }, [ _('Received') ]),
                ' ',
                E('strong', { 'style': 'border-bottom:2px solid ' + green }, [ _('Sent') ])
            ])
        ]);
    }
});
