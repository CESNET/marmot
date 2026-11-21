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

/* Returns @p points ([[time, value], ...], oldest first) with a point without a value between two
 * pieces that splitGaps() tells apart, so that a gap is not drawn as a line. */
function withGaps(points, step) {
    const joined = [];

    for (const part of splitGaps(points, step)) {
        if (joined.length > 0)
            joined.push([ (joined[joined.length - 1][0] + part[0][0]) / 2, null ]);
        joined.push(...part);
    }

    return joined;
}

/* The promise of load(), made on the first call. */
let uplotLoaded = null;

/* The sides of the axes of uPlot: 1 is right and 3 is left. A third scale has no axis, its
 * values are in the legend. */
const AXIS_SIDES = { left: 3, right: 1, third: 1 };

/* Returns the color @p color (rgb or rgba, as computed by the browser) with the opacity
 * @p alpha. */
function withAlpha(color, alpha) {
    const [ r, g, b ] = color.match(/[\d.]+/g);

    return 'rgba(%s, %s, %s, %s)'.format(r, g, b, alpha);
}

/* Returns the value of the custom property @p name of the page, such as the color of a series. */
function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

/* Returns the colors of the text and of the grid of a chart in the element @p el, which follow
 * the color of the theme. */
function themeColors(el) {
    const text = getComputedStyle(el).color;

    return { text, grid: withAlpha(text, 0.2) };
}

/* Calls @p make with the width of the element @p el when it has one, which is after it was
 * added to the page, for the chart that it returns, and resizes the chart when the width changes.
 * Once the element has left the page, the chart is destroyed, so that uPlot lets it go. */
function observeWidth(el, make, height) {
    let u = null;
    const observer = new ResizeObserver(() => {
        if (u && !el.isConnected) {
            u.destroy();
            observer.disconnect();
        }
        else if (!u && el.clientWidth > 0) {
            u = make(el.clientWidth);
        }
        else if (u && el.clientWidth > 0 && u.width !== el.clientWidth) {
            u.setSize({ width: el.clientWidth, height: height() });
        }
    });

    observer.observe(el);

    return () => u;
}

/* Returns the width of the axis @p axisIdx of the chart @p u for its labels @p values, the size
 * function of uPlot (from its demo axis-autosize), so that a long label is not cut off. */
function axisSize(u, values, axisIdx, cycleNum) {
    const axis = u.axes[axisIdx];

    // uPlot asks again while the layout settles, the first answer stays.
    if (cycleNum > 1)
        return axis._size;

    const longest = (values || []).reduce((a, b) => String(b).length > a.length ? String(b) : a,
        '');

    u.ctx.font = axis.font[0];

    return Math.ceil(axis.ticks.size + axis.gap +
        (longest ? u.ctx.measureText(longest).width / window.devicePixelRatio : 0));
}

/* Returns the time axis of uPlot in the colors @p colors. */
function timeAxis(colors) {
    return { stroke: colors.text, grid: { stroke: colors.grid, width: 1 },
        ticks: { stroke: colors.grid, width: 1 } };
}

/* Returns the axes of uPlot for the time axis and for the scales @p scales of timeChart(), in the
 * colors @p colors. Only the first scale has a grid. */
function timeAxes(scales, colors) {
    const axes = Object.keys(scales).map((key, i) => Object.assign(timeAxis(colors), {
        scale: key,
        side: AXIS_SIDES[scales[key].side],
        show: scales[key].side !== 'third',
        grid: { show: i === 0, stroke: colors.grid, width: 1 },
        values: (u, values) => values.map(scales[key].format),
        size: axisSize
    }));

    return [ timeAxis(colors) ].concat(axes);
}

/* Returns the start of the bucket of @p step seconds that holds the time @p t, among the starts
 * @p times, or null if there is none. */
function bucketAt(times, step, t) {
    let found = null;

    for (const start of times)
        if (start <= t)
            found = start;

    return found !== null && t < found + step ? found : null;
}

/* Returns the starts of the buckets that the selection of @p u, a drag along the time, touches. */
function bucketsDragged(u, times, step) {
    const from = u.posToVal(u.select.left, 'x');
    const to = u.posToVal(u.select.left + u.select.width, 'x');

    return times.filter(start => start + step > from && start <= to);
}

/* Draws a translucent band over each of the buckets @p starts of @p step seconds in @p u. */
function drawBands(u, starts, step, color) {
    const area = u.bbox;

    u.ctx.save();
    u.ctx.beginPath();
    u.ctx.rect(area.left, area.top, area.width, area.height);
    u.ctx.clip();
    u.ctx.fillStyle = color;
    for (const start of starts) {
        const x0 = u.valToPos(start, 'x', true);
        const x1 = u.valToPos(start + step, 'x', true);

        u.ctx.fillRect(x0, area.top, x1 - x0, area.height);
    }
    u.ctx.restore();
}

/* Returns the options of uPlot for the series and the scales of timeChart() @p options. */
function timeOptions(options, colors) {
    const scales = { x: { time: true } };

    for (const key of Object.keys(options.scales))
        scales[key] = { range: (u, min, max) =>
            [ 0, Math.max(max > 0 ? max * 1.1 : 0, options.scales[key].top || 1) ] };

    return {
        height: options.height || 200,
        scales,
        axes: timeAxes(options.scales, colors),
        // A drag shorter than 4 pixels is a click.
        cursor: { drag: { x: !!options.select, y: false, setScale: false, dist: 4 } },
        series: [ {} ].concat(options.series.map(series => ({
            label: series.label,
            scale: series.scale,
            show: series.show !== false,
            stroke: cssVar(series.colorVar),
            width: 1.5,
            value: (u, v) => v === null || v === undefined ? '-' : series.value(v)
        })))
    };
}

/* Makes the buckets of the chart @p chart selectable, with the options @p select ({ step,
 * onSelect }). A click selects the bucket under the cursor, and a click on the only selected one
 * clears the selection. A drag selects the buckets it touches. The selection is a list of the
 * starts of the buckets, in chart.selected, and chart.times is the list of the starts. */
function addSelect(opts, chart, select) {
    let dragged = false;

    opts.hooks = {
        setSelect: [ u => {
            dragged = true;
            chart.selected = bucketsDragged(u, chart.times, select.step);
            u.setSelect({ left: 0, width: 0, top: 0, height: 0 }, false);
            u.redraw(false, false);
            select.onSelect(chart.selected);
        } ],
        init: [ u => {
            u.over.addEventListener('mousedown', () => { dragged = false; });
            u.over.addEventListener('click', () => {
                const start = bucketAt(chart.times, select.step,
                    u.posToVal(u.cursor.left, 'x'));

                if (dragged || start === null)
                    return;

                const only = chart.selected.length === 1 && chart.selected[0] === start;

                chart.selected = only ? [] : [ start ];
                u.redraw(false, false);
                select.onSelect(chart.selected);
            });
        } ],
        draw: [ u => drawBands(u, chart.selected, select.step,
            withAlpha(themeColors(u.root).text, 0.15)) ]
    };
}

/* Returns the chart of timeChart(), made in the width @p width. */
function makeTimeChart(el, options, chart, width) {
    const opts = timeOptions(options, themeColors(el));

    if (options.select) {
        addSelect(opts, chart, options.select);
        // The buckets themselves set the range, so that one bucket gets a range too, and the
        // last one is as wide as the others, so that it can be clicked.
        opts.scales.x.range = () => chart.times.length === 0 ? [ 0, options.select.step ]
            : [ chart.times[0], chart.times[chart.times.length - 1] + options.select.step ];
    }

    opts.width = width;

    return new window.uPlot(opts, chart.data, el);
}

/* Returns the colour of the bars of the kind @p kind in the timeline, with the colour @p text of
 * the text as the base of the kind unknown. */
function barColor(kind, text) {
    return cssVar('--marmot-' + kind + '-fg') || withAlpha(text, 0.25);
}

/* Draws the bars of the intervals of the lanes @p lanes in @p u, the first lane on top. */
function drawLanes(u, lanes, text) {
    const area = u.bbox;
    const fills = {};

    u.ctx.save();
    u.ctx.beginPath();
    u.ctx.rect(area.left, area.top, area.width, area.height);
    u.ctx.clip();
    lanes.forEach((lane, i) => {
        const top = u.valToPos(lanes.length - i, 'lane', true);
        const bottom = u.valToPos(lanes.length - i - 1, 'lane', true);
        const margin = (bottom - top) * 0.15;

        const bars = [];

        for (const [ j, interval ] of lane.intervals.entries()) {
            if (interval.to <= u.scales.x.min || interval.from >= u.scales.x.max)
                continue;

            // A gap of a pixel before every interval but the first tells two bars apart.
            const x0 = u.valToPos(Math.max(interval.from, u.scales.x.min), 'x', true) +
                (j > 0 ? 1 : 0);
            const x1 = u.valToPos(Math.min(interval.to, u.scales.x.max), 'x', true);

            bars.push({ x0, width: x1 - x0, kind: interval.kind });
        }

        // A short interval, such as an outage of minutes in a month, is drawn 2 pixels wide on
        // top of its neighbours, so that it stays visible.
        bars.sort((a, b) => b.width - a.width);
        for (const bar of bars) {
            fills[bar.kind] = fills[bar.kind] || barColor(bar.kind, text);
            u.ctx.fillStyle = fills[bar.kind];
            u.ctx.fillRect(bar.x0, top + margin, Math.max(bar.width, 2),
                bottom - top - 2 * margin);
        }
    });
    u.ctx.restore();
}

/* Returns the interval of the lanes @p lanes at the cursor of @p u, as { lane, interval }, or
 * null if the cursor is not on one. */
function intervalAtCursor(u, lanes) {
    const row = lanes.length - 1 - Math.floor(u.posToVal(u.cursor.top, 'lane'));
    const t = u.posToVal(u.cursor.left, 'x');
    const lane = lanes[row];
    const interval = lane && lane.intervals.find(item => item.from <= t && t < item.to);

    return interval ? { lane, interval } : null;
}

/* Shows the tooltip @p tip at the cursor of @p u for the interval of the lanes @p lanes under it,
 * or hides it. The text of an interval may come from the network, so it is only set as text. */
function showTip(u, tip, lanes) {
    const hit = u.cursor.left >= 0 ? intervalAtCursor(u, lanes) : null;

    tip.hidden = !hit;
    if (!hit)
        return;

    tip.replaceChildren(
        E('strong', {}, [ hit.lane.label ]), E('br'),
        hit.interval.text, E('br'),
        '%s – %s'.format(format.formatTime(hit.interval.from),
            format.formatTime(hit.interval.to)));

    const left = u.cursor.left + 12;

    tip.style.left = (left + tip.offsetWidth > u.over.clientWidth
        ? u.cursor.left - 12 - tip.offsetWidth : left) + 'px';
    tip.style.top = (u.cursor.top + 12) + 'px';
}

/* Returns the chart of timeline() in the width @p width, for the state @p now ({ lanes, from, to
 * }) that setData() keeps up to date. */
function makeTimeline(el, now, tip, width) {
    const colors = themeColors(el);
    const axis = { stroke: colors.text, grid: { show: false }, ticks: { show: false } };
    const u = new window.uPlot({
        width,
        height: timelineHeight(now.lanes),
        legend: { show: false },
        cursor: { drag: { x: false, y: false, setScale: false }, points: { show: false } },
        scales: {
            x: { time: true, range: () => [ now.from, now.to ] },
            lane: { range: () => [ 0, Math.max(1, now.lanes.length) ] }
        },
        axes: [
            timeAxis(colors),
            Object.assign({}, axis, {
                scale: 'lane',
                splits: () => now.lanes.map((lane, i) => now.lanes.length - i - 0.5),
                values: () => now.lanes.map(lane => lane.label),
                size: axisSize
            })
        ],
        series: [ {}, { scale: 'lane' } ],
        hooks: {
            draw: [ u => drawLanes(u, now.lanes, colors.text) ],
            setCursor: [ u => showTip(u, tip, now.lanes) ]
        }
    }, [ [ now.from, now.to ], [ null, null ] ], el);

    u.over.appendChild(tip);

    return u;
}

/* Returns the height of a timeline of the lanes @p lanes: a row for each and the time axis. */
function timelineHeight(lanes) {
    return 36 * Math.max(1, lanes.length) + 60;
}

return baseclass.extend({
    /* Loads uPlot with its style sheet, and returns the promise that resolves when it is there.
     * Only the first call loads it. A view calls this before it makes a chart. */
    load() {
        if (!uplotLoaded)
            uplotLoaded = new Promise((resolve, reject) => {
                document.head.appendChild(E('link', { 'rel': 'stylesheet',
                    'href': L.resource('marmot/uplot/uPlot.min.css') }));
                document.head.appendChild(E('script', {
                    'src': L.resource('marmot/uplot/uPlot.iife.min.js'),
                    'load': resolve,
                    'error': reject
                }));
            });

        return uplotLoaded;
    },

    /* Returns { el, setData, setSelection } of a chart of values over the time, without zoom.
     * @p options.series are { label, colorVar, scale, show, value } where colorVar is the name of
     * a custom property for the color and value(v) formats a value for the legend. A series
     * is on the scale @p options.scales[scale], which is { side, format, top } where side is
     * left, right or third (without an axis), format(v) formats a value for the axis and top is
     * the least top of the scale (1 by default), which goes from 0. @p options.height is 200 by
     * default. With @p options.select ({ step, onSelect }) the user selects the buckets of step
     * seconds by a click or a drag, and onSelect is called with the list of their starts.
     * setData(times, columns) shows the epoch seconds @p times and a list @p columns of an array
     * of values for each series, with null for a gap. setSelection(starts) sets the selected
     * buckets without calling onSelect. */
    timeChart(options) {
        const el = E('div', { 'class': 'marmot-chart' });
        const chart = { data: [ [] ].concat(options.series.map(() => [])), times: [],
            selected: [] };
        const plot = observeWidth(el, width => makeTimeChart(el, options, chart, width),
            () => options.height || 200);

        return {
            el,

            setData(times, columns) {
                chart.data = [ times ].concat(columns);
                chart.times = times;
                if (plot())
                    plot().setData(chart.data);
            },

            setSelection(starts) {
                chart.selected = starts.slice().sort((a, b) => a - b);
                if (plot())
                    plot().redraw(false, false);
            }
        };
    },

    /* Returns the intervals of the log @p log (oldest first, entries with a since), as
     * { from, to, kind, text } of timeline(), made by @p kindOf and @p textOf for an entry. Each
     * runs to the next entry. The last runs to @p now if @p known, the value is still known, else
     * to @p lastSeen, followed by an interval that is unknown. */
    intervals(log, kindOf, textOf, known, lastSeen, now) {
        const intervals = log.map((entry, i) => ({
            from: entry.since,
            to: i + 1 < log.length ? log[i + 1].since
                : (known ? now : Math.max(entry.since, lastSeen)),
            kind: kindOf(entry),
            text: textOf(entry)
        }));

        if (log.length > 0 && !known && intervals[intervals.length - 1].to < now)
            intervals.push({ from: intervals[intervals.length - 1].to, to: now, kind: 'unknown',
                text: _('unknown') });

        return intervals;
    },

    /* Returns { el, setData } of a timeline, the bars of intervals in lanes over the time. The
     * lanes of setData(lanes, from, to) are { label, intervals: [{ from, to, kind, text }] } in
     * epoch seconds, where kind is a kind of badge or unknown, and from and to are the ends of
     * the time that is shown. The label and the text are only set as text. */
    timeline() {
        const now = { lanes: [], from: 0, to: 1 };
        const el = E('div', { 'class': 'marmot-chart' });
        const tip = E('div', { 'class': 'marmot-chart-tip', 'hidden': true });
        const plot = observeWidth(el, width => makeTimeline(el, now, tip, width),
            () => timelineHeight(now.lanes));

        return {
            el,

            setData(lanes, from, to) {
                Object.assign(now, { lanes, from, to });

                const u = plot();

                if (!u)
                    return;

                u.setSize({ width: u.width, height: timelineHeight(lanes) });
                u.setData([ [ from, to ], [ null, null ] ]);
            }
        };
    },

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

    /* Returns { el, update } of a chart of the received and the sent rate. update(rx, tx) shows
     * the replies @p rx and @p tx of getSeries(), or null, where two points that are further
     * apart than 3 steps are not joined. */
    trafficChart(rx, tx) {
        const chart = this.timeChart({
            series: [
                { label: _('Received'), colorVar: '--marmot-series-1', scale: 'rate',
                    value: v => format.formatRate(v) },
                { label: _('Sent'), colorVar: '--marmot-series-2', scale: 'rate',
                    value: v => format.formatRate(v) }
            ],
            // At least 1 KiB/s high, so that the ticks of a quiet device are whole bytes.
            scales: { rate: { side: 'left', top: 1024, format: v => format.formatRate(v) } }
        });

        const update = (rx, tx) => {
            const rxPoints = rx ? withGaps(rx.points, rx.step) : [];
            const txPoints = tx ? withGaps(tx.points, tx.step) : [];
            const times = [ ...new Set(rxPoints.concat(txPoints).map(p => p[0])) ]
                .sort((a, b) => a - b);
            const column = points => {
                const values = new Map(points);

                // Only null is a gap, a time that only the other series has is spanned.
                return times.map(t => values.has(t) ? values.get(t) : undefined);
            };

            chart.setData(times, [ column(rxPoints), column(txPoints) ]);
        };

        update(rx, tx);

        return { el: chart.el, update };
    }
});
