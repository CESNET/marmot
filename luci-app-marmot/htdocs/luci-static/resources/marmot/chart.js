'use strict';
'require baseclass';
'require marmot.format as format';

const SVG_NS = 'http://www.w3.org/2000/svg';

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

/* Splits @p points ([[time, value], ...], oldest first) where two neighbours are further apart
 * than 3 times @p step seconds, the step that the series reports, but at least 360 seconds, so
 * that a gap is not drawn as a line. Without a step the points stay in one piece. */
function splitGaps(points, step) {
    const limit = 3 * Math.max(step || 0, 120);
    const parts = [];
    let part = [];

    for (const point of points) {
        if (step > 0 && part.length > 0 && point[0] - part[part.length - 1][0] > limit) {
            parts.push(part);
            part = [];
        }
        part.push(point);
    }

    if (part.length > 0)
        parts.push(part);

    return parts;
}

return baseclass.extend({
    /* Returns a line chart of the series @p lines, which are { points: [[time, value], ...],
     * color, step } and share the time axis and the scale from 0 to a round maximum. @p unit
     * formats a value for the axis. The text takes the color of the theme. A line with a step
     * (the one that the series reports) is broken where a gap is over 3 steps, see splitGaps(). */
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
                [ format.formatStamp(t0) ]),
            svg('text', Object.assign({ x: width - 4, y: height - 4, 'text-anchor': 'end' },
                label), [ format.formatStamp(t1) ])
        ];

        for (const line of lines) {
            for (const part of splitGaps(line.points, line.step)) {
                // A piece of one point draws nothing as a line, so its value shows as a dot.
                if (part.length === 1) {
                    parts.push(svg('circle', { cx: x(part[0][0]), cy: y(part[0][1]),
                        r: '3', fill: line.color }));
                    continue;
                }
                parts.push(svg('polyline', {
                    points: part.map(p => '%.1f,%.1f'.format(x(p[0]), y(p[1]))).join(' '),
                    fill: 'none',
                    stroke: line.color,
                    'stroke-width': '1.5'
                }));
            }
        }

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
                { points: rx ? rx.points : [], color: blue, step: rx ? rx.step : 0 },
                { points: tx ? tx.points : [], color: green, step: tx ? tx.step : 0 }
            ], v => format.formatRate(v)),
            E('div', {}, [
                E('strong', { 'style': 'border-bottom:2px solid ' + blue }, [ _('Received') ]),
                ' ',
                E('strong', { 'style': 'border-bottom:2px solid ' + green }, [ _('Sent') ])
            ])
        ]);
    }
});
