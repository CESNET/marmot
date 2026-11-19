'use strict';
'require baseclass';
'require rpc';
'require ui';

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

const callModuleDevice = rpc.declare({
    object: 'marmot',
    method: 'module_device',
    params: [ 'module', 'mac' ],
    expect: { '': {} },
    reject: true
});

const callPorts = rpc.declare({
    object: 'marmot',
    method: 'ports',
    params: [ 'offset', 'limit' ],
    expect: { '': {} }
});

const callIgnoreAdd = rpc.declare({
    object: 'marmot',
    method: 'ignore_add',
    params: [ 'alert_type', 'subject' ],
    reject: true
});

const callAlertDisregard = rpc.declare({
    object: 'marmot',
    method: 'alert_disregard',
    params: [ 'id' ],
    reject: true
});

const callAlerts = rpc.declare({
    object: 'marmot',
    method: 'alerts',
    params: [ 'state', 'offset', 'limit' ],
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
    callStatus,
    callDevices,
    callDevice,
    callModuleDevice,
    callAlerts,
    callPorts,
    callIgnoreAdd,

    /* Shows @p text as a notification of the kind @p type, which is info, warning or danger. */
    notify(text, type) {
        ui.addNotification(null, E('p', {}, [ text ]), type);
    },

    /* Returns the button that disregards the open alert @p alert, or an empty text if it cannot be
     * disregarded. @p readonly disables it, and @p done is called after the alert was
     * disregarded. */
    disregardButton(alert, readonly, done) {
        if (!alert.disregardable)
            return '';

        return E('button', {
            'class': 'cbi-button',
            'disabled': readonly ? true : null,
            'click': ev => {
                ev.stopPropagation();
                this.showDisregard(alert, done);
            }
        }, [ _('Disregard') ]);
    },

    /* Asks before the alert @p alert is disregarded. */
    showDisregard(alert, done) {
        const texts = {
            port_down: _('Accept that this port stays disconnected? Its next disconnection after the link comes back alerts again.'),
            speed_changed: _('Accept the current speed of this port as its expected speed? A later change, also back to the former speed, alerts again.')
        };
        const text = this.ownValue(texts, alert.alert_type) || _('Disregard this alert?');

        ui.showModal(_('Disregard alert'), [
            E('p', {}, [ text ]),
            E('div', { 'class': 'right' }, [
                E('button', { 'class': 'cbi-button', 'click': ui.hideModal }, [ _('Cancel') ]),
                ' ',
                E('button', {
                    'class': 'cbi-button cbi-button-positive',
                    'click': ui.createHandlerFn(this, 'handleDisregard', alert.id, done)
                }, [ _('Disregard') ])
            ])
        ]);
    },

    /* Disregards the alert @p id and calls @p done. */
    handleDisregard(id, done) {
        return callAlertDisregard(id).then(() => {
            ui.hideModal();
            return done();
        }).catch(e => {
            ui.hideModal();
            this.notify(_('The alert could not be disregarded: %s').format(e.message || e),
                'danger');
        });
    },

    /* Returns the state of @p alert as text. */
    stateText(alert) {
        if (alert.open) {
            return alert.resolution_pending ? _('open, resolution pending') : _('open');
        }

        if (alert.resolved) {
            if (alert.closure == 'ignored')
                return _('ignored');

            if (alert.closure == 'disregarded')
                return _('disregarded');

            return alert.closure == 'untracked' ? _('no longer monitored') : _('resolved');
        }

        return _('event');
    },

    /* Fills the element @p el with the buttons to move between the pages of @p size items, for
     * the page that starts at @p offset of @p total items. @p goTo is called with the offset of
     * the page to show. */
    fillPager(el, offset, total, size, goTo) {
        const last = Math.min(offset + size, total);

        el.replaceChildren(
            E('button', {
                'class': 'cbi-button',
                'disabled': offset > 0 ? null : true,
                'click': () => goTo(Math.max(0, offset - size))
            }, [ _('Previous') ]),
            ' ',
            total ? _('%d to %d of %d').format(offset + 1, last, total) : '',
            ' ',
            E('button', {
                'class': 'cbi-button',
                'disabled': last < total ? null : true,
                'click': () => goTo(offset + size)
            }, [ _('Next') ]));
    },

    /* Returns the alert type @p type as words, such as "New device". The labels are the
     * titles of src/core/alert_type.cc. */
    typeLabel(type) {
        const labels = {
            new_device: _('New device'),
            device_gone: _('Device gone'),
            ip_without_lease: _('IP address without lease'),
            new_open_port: _('New open port'),
            port_down: _('Port down'),
            speed_changed: _('Speed changed'),
            error_rate: _('High error rate'),
            wan_down: _('WAN down'),
            device_moved: _('Device moved'),
            cpu_high: _('High CPU load'),
            ram_high: _('High memory use'),
            temperature_high: _('High temperature'),
            storage_low: _('Low storage'),
            wan_saturated: _('WAN saturated'),
            device_traffic: _('Device traffic'),
            wifi_channel_overloaded: _('Wi-Fi channel overloaded'),
            scan: _('Scan'),
            switch_unreachable: _('Switch unreachable')
        };

        return this.ownValue(labels, type) || String(type || '').replace(/_/g, ' ');
    },

    /* Returns the value of the key @p key in the table @p table, or undefined if the table has
     * no such key of its own. An inherited name such as "constructor" is not a key. */
    ownValue(table, key) {
        return Object.prototype.hasOwnProperty.call(table, key) ? table[key] : undefined;
    },

    /* Returns the subject @p subject of an alert as text. */
    subjectText(subject) {
        switch (subject ? subject.kind : 'none') {
        case 'mac':
            return subject.mac;
        case 'ip':
            return subject.ip;
        case 'port':
            return subject.switch ? '%s / %s'.format(subject.switch, subject.port) : subject.port;
        case 'switch':
            return _('switch %s').format(subject.switch);
        case 'network':
            return _('network %s').format(subject.network);
        default:
            return _('router');
        }
    },

    /* Returns the label of the severity of @p alert, with the highest one it reached if that is
     * above the current one. */
    severityLabel(alert) {
        const order = [ 'info', 'warning', 'critical' ];
        const higher = order.indexOf(alert.peak) > order.indexOf(alert.severity);

        return E('span', {}, [
            E('span', { 'class': 'label' }, [ this.orDash(alert.severity) ]),
            higher ? ' ' + _('highest: %s').format(alert.peak) : ''
        ]);
    },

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

    /* Formats the epoch seconds @p seconds as the time of day of the browser, such as "10:37". */
    formatClock(seconds) {
        return new Date(seconds * 1000).toLocaleTimeString([], {
            hour: '2-digit',
            minute: '2-digit'
        });
    },

    /* Formats @p value (bytes per second) with a binary prefix, such as "1.5 KiB/s". */
    formatRate(value) {
        return '%1024.1mB/s'.format(value || 0);
    },

    /* Formats @p value (bytes) with a binary prefix, such as "1.50 MiB". */
    formatBytes(value) {
        return '%1024.2mB'.format(value || 0);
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

    /* Returns a table of @p titles with a row for every item of @p items, made by @p toCells. */
    listTable(titles, items, toCells) {
        const table = this.makeTable(titles);

        this.fillTable(table, items.map(toCells), _('None'));

        return table;
    },

    /* Replaces the rows of @p table with @p rows, which are arrays of cells, or shows @p empty.
     * Every cell is passed to E() inside an array, so a string becomes a text node and network
     * text is never read as markup. A row may be given as { cells, onclick } to make it a link. */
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
                [ this.formatStamp(t0) ]),
            svg('text', Object.assign({ x: width - 4, y: height - 4, 'text-anchor': 'end' },
                label), [ this.formatStamp(t1) ])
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
            ], v => this.formatRate(v)),
            E('div', {}, [
                E('strong', { 'style': 'border-bottom:2px solid ' + blue }, [ _('Received') ]),
                ' ',
                E('strong', { 'style': 'border-bottom:2px solid ' + green }, [ _('Sent') ])
            ])
        ]);
    }
});
