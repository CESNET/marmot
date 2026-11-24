'use strict';
'require view';
'require poll';
'require ui';
'require uci';
'require marmot.api as api';
'require marmot.alerts as alerts';
'require marmot.chart as chart';
'require marmot.elements as elements';
'require marmot.format as format';
'require marmot.flows as flows';
'require marmot.vendors as vendors';

/* Returns the source @p source of a name as text. */
function sourceText(source) {
    return source === 'mdns' ? _('mDNS') : source;
}

/* Returns the rows of the history of a value as "value, first seen, last seen". On a small
 * screen the value has a line of its own. */
function historyTable(items, valueOf) {
    const table = elements.listTable([ _('Value'), _('First seen'), _('Last seen') ], items,
        item => [ valueOf(item), format.formatTime(item.first), format.formatTime(item.last) ]);

    table.classList.add('marmot-history');

    return table;
}

/* Returns the change log @p log, which the daemon lists oldest first, newest first. */
function newestFirst(log) {
    return (log || []).slice().reverse();
}

/* Returns the lanes of the timeline of the presence and of the port of the device @p device. */
function timelineLanes(device, now) {
    return [
        { label: _('Presence'), intervals: chart.intervals(device.online || [],
            entry => entry.online ? 'ok' : (device.watched ? 'danger' : 'muted'),
            entry => entry.online ? _('online') : _('offline'),
            device.now_online !== undefined, device.last_seen || 0, now) },
        { label: _('Port'), intervals: chart.intervals(device.attached || [],
            () => 'info',
            entry => entry.switch ? '%s / %s'.format(entry.switch, entry.port) : entry.port,
            device.attached_now !== undefined,
            device.attached_seen || device.last_seen || 0, now) }
    ];
}

/* Returns the lanes of the timeline of the services of the device @p device: a lane for each TCP
 * port that it is known to serve or that the hours @p hours of the flows say it served, with an
 * interval for each hour in which it did. */
function serviceLanes(device, hours) {
    const ports = new Set((device.services || []).map(item => item.port));

    for (const hour of hours)
        for (const port of hour.open_ports || [])
            ports.add(port);

    return [ ...ports ].sort((a, b) => a - b).map(port => ({
        label: _('TCP %d').format(port),
        intervals: hours.filter(hour => (hour.open_ports || []).includes(port)).map(hour => ({
            from: hour.start,
            to: hour.start + 3600,
            kind: 'ok',
            text: _('TCP server observed in this hour')
        }))
    }));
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
    return api.TRAFFIC_FIELDS.map(([ field ]) => E('input', {
        'id': 'marmot-' + field,
        'class': 'cbi-input-text marmot-number',
        'type': 'number',
        'min': '1',
        'max': '100000',
        'value': annotation[field] || '',
        'placeholder': globalThreshold(field),
        'disabled': readonly ? true : null
    }));
}

/* Returns the global severity of the device traffic alerts as its title, and "" if the
 * configuration cannot be read. */
function globalSeverity() {
    const value = uci.get('marmot', 'load_rules', 'device_traffic_severity');

    if (uci.sections('marmot').length === 0)
        return '';

    return (api.SEVERITIES.find(([ name ]) => name === value) || api.SEVERITIES[1])[1];
}

/* Returns the select of the severity of the traffic alerts of the device with the annotation
 * @p annotation, which is disabled if @p readonly. Its first entry, which clears the setting,
 * shows the global severity if the configuration can be read. */
function severitySelect(annotation, readonly) {
    const global = globalSeverity();
    const choices = [ [ '', global ? _('Default (%s)').format(global) : _('Default') ] ]
        .concat(api.SEVERITIES);

    return E('select', {
        'id': 'marmot-traffic-severity',
        'class': 'cbi-input-select',
        'disabled': readonly ? true : null
    }, choices.map(([ name, title ]) => E('option', {
        'value': name,
        'selected': (annotation.traffic_severity || '') === name ? true : null
    }, [ title ])));
}

/* Returns the field of a form for the input @p input, in the markup of a LuCI form, with the
 * title @p title and, if given, the description @p description under the input. @p field, if
 * given, is what holds the input, such as the wrapper of a checkbox. */
function valueField(title, input, field, description) {
    return E('div', { 'class': 'cbi-value' }, [
        E('label', { 'class': 'cbi-value-title', 'for': input.id }, [ title ]),
        E('div', { 'class': 'cbi-value-field' }, [
            field || input,
            description ? E('div', { 'class': 'cbi-value-description' }, [ description ]) : ''
        ])
    ]);
}

/* Returns a section of the detail with the title @p title. */
function section(title, content) {
    return E('div', { 'class': 'cbi-section' }, [ E('h4', {}, [ title ]), content ]);
}

return view.extend({
    /* Reads the device of the address in the page address, its alerts and the status. The last
     * item is why there is no device: missing if the daemon answers and refused the address,
     * else unavailable, which keeps what is shown and what the user typed. */
    async load() {
        this.mac = (new URLSearchParams(location.search).get('mac') || '').toLowerCase();

        await Promise.all([ chart.load(), L.resolveDefault(uci.load('marmot'), null) ]);

        if (this.vendors === undefined)
            this.vendors = await vendors.load();

        const subject = { kind: 'mac', mac: this.mac };

        try {
            return await Promise.all([
                api.callDevice(this.mac),
                L.resolveDefault(api.callAlerts('open', 0, 25, subject), {}),
                L.resolveDefault(api.callAlerts('resolved', 0, 25, subject), {}),
                L.resolveDefault(api.callStatus(), {})
            ]);
        } catch (e) {
            const status = await L.resolveDefault(api.callStatus(), {});

            // A daemon that was down when the device was asked for and answers now refused
            // nothing, so the device is asked for again before the page and the typed input go.
            const again = status.version && api.refused(e) &&
                await api.callDevice(this.mac).then(() => null, error => error);

            return [ null, {}, {}, status,
                again && api.refused(again) ? 'missing' : 'unavailable' ];
        }
    },

    render(data) {
        this.readonly = !L.hasViewPermission();
        // Whether the details of the operating system are shown, kept across the refreshes.
        this.os_details = { open: false };
        this.title = E('h2');
        this.notice = E('div');
        this.body = E('div');

        this.update(data);

        poll.add(() => this.load().then(next => this.update(next)), 10);
        // The series change once a minute.
        poll.add(() => this.updateTraffic(), 60);
        // The hours of the flows are up to 1,536 rows, so they are read once a minute.
        poll.add(() => this.updateHours(), 60);

        return E('div', {}, [
            E('p', {}, [ E('a', { 'href': L.url('admin/services/marmot/devices') },
                [ '← ' + _('Devices') ]) ]),
            this.title,
            this.notice,
            this.body
        ]);
    },

    /* Shows the device @p device with its alerts @p open and @p past, and the status @p status,
     * or why there is none. The inputs and the chart are made once, with the first device. */
    update([ device, open, past, status, problem ]) {
        this.notice.replaceChildren(problem === 'unavailable'
            ? E('div', { 'class': 'alert-message warning' }, [ _('Marmot is unavailable.') ])
            : '');

        if (problem === 'missing') {
            this.built = false;
            this.title.textContent = '';
            this.body.replaceChildren(E('p', {}, [ _('No such device') ]));
            return;
        }

        // The next poll tries again, and what is shown stays.
        if (problem)
            return;

        this.device = device;
        const flowsModule = (status.modules || []).find(module => module.name === 'flows');

        const wasRunning = this.flowsRunning;

        // The services and the guesses stay while the module is listed, the hours only while it
        // runs.
        this.hasFlows = !!flowsModule;
        this.flowsRunning = !!flowsModule && flowsModule.enabled && flowsModule.state === 'running';
        if (!this.flowsRunning) {
            this.hours_reply = null;
            // A reply that is still on its way belongs to the run that stopped.
            this.hours_run = (this.hours_run || 0) + 1;
        }
        // A module that runs again gets its hours now, not with the next poll of a minute.
        else if (this.built && !wasRunning)
            this.updateHours();

        if (!this.built)
            this.build(device);

        this.title.textContent = device.name || this.mac;

        const [ top, rest, after ] = this.detailSections(device, open, past);
        const now = Date.now() / 1000;
        const first = Math.min(now - 60, ...(device.online || []).concat(device.attached || [])
            .map(entry => entry.since));

        this.details.replaceChildren(...top);
        this.more.replaceChildren(...rest);
        this.after.replaceChildren(...after);
        this.services_section.hidden = !this.hasFlows;
        this.showHours();
        this.updateServices();
        this.timeline.setData(timelineLanes(device, now), first, now);
    },

    /* Makes the parts that update() does not draw again: the inputs, which keep what the user
     * typed, and the chart of the traffic. */
    build(device) {
        const annotation = device.annotation || {};

        this.name = E('input', {
            'id': 'marmot-name',
            'class': 'cbi-input-text',
            'type': 'text',
            'maxlength': '64',
            'value': annotation.name || '',
            'disabled': this.readonly ? true : null
        });
        this.description = E('input', {
            'id': 'marmot-description',
            'class': 'cbi-input-text',
            'type': 'text',
            'maxlength': '128',
            'value': annotation.description || '',
            'disabled': this.readonly ? true : null
        });
        this.watched = E('input', {
            'id': 'marmot-watched',
            'type': 'checkbox',
            'checked': annotation.watched ? true : null,
            'disabled': this.readonly ? true : null
        });
        this.traffic_inputs = trafficInputs(annotation, this.readonly);
        this.traffic_severity = severitySelect(annotation, this.readonly);
        this.traffic = chart.trafficChart(null, null);
        this.traffic_section = section(_('Traffic of the last 24 hours'), this.traffic.el);
        this.traffic_section.hidden = true;
        this.timeline = chart.timeline();
        this.details = E('div');
        this.more = E('div');
        this.services_timeline = chart.timeline();
        this.services_table = E('div');
        this.services_hours = E('div', {}, [
            this.services_timeline.el,
            E('p', {}, [ _('Each mark is an hour of the last 24 in which the device answered as a TCP server on the port. An empty hour means it was not observed, not that the port was closed. The hours are kept in memory only, so they start empty again when Marmot or its flows module restarts. The table below is kept across restarts.') ])
        ]);
        this.services_section = section(_('Services'), E('div', {}, [
            this.services_hours,
            this.services_table
        ]));
        this.services_section.hidden = true;
        this.flow_panel = flows.hoursPanel();
        this.flow_section = section(_('Flow statistics'), this.flow_panel.el);
        this.flow_section.hidden = true;
        this.after = E('div');

        this.body.replaceChildren(
            this.details,
            section(_('Presence and port'), this.timeline.el),
            this.more,
            this.services_section,
            this.flow_section,
            this.after,
            this.traffic_section,
            E('hr'),
            this.settings());
        this.built = true;

        this.updateTraffic();
        this.updateHours();
    },

    /* Reads the hours of the flows of the device, if the module runs, and shows what depends on
     * them. */
    updateHours() {
        if (!this.built || !this.flowsRunning)
            return Promise.resolve();

        const run = this.hours_run;

        return L.resolveDefault(api.callModuleDevice('flows', this.mac), null).then(reply => {
            if (reply && this.flowsRunning && run === this.hours_run) {
                this.hours_reply = reply;
                this.showHours();
                this.updateServices();
                this.flow_panel.update(reply,
                    ((this.device.modules || {}).flows || {}).stats);
            }
        });
    },

    /* Shows the parts that need the hours of the flows only while there are hours read since the
     * module last started, so that the hours from before a stop never show. */
    showHours() {
        this.services_hours.hidden = !this.hours_reply;
        this.flow_section.hidden = !this.hours_reply;
    },

    /* Shows the timeline and the table of the services of the device. */
    updateServices() {
        if (!this.hasFlows)
            return;

        const hours = (this.hours_reply || {}).hours || [];
        const now = Date.now() / 1000;
        const first = Math.min(now - 3600, ...hours.map(hour => hour.start));
        const last = Math.max(now, ...hours.map(hour => hour.start + 3600));

        this.services_timeline.setData(serviceLanes(this.device, hours), first, last);
        this.services_table.replaceChildren(elements.listTable(
            [ _('Port'), _('Banner'), _('First seen'), _('Last seen') ],
            this.device.services || [],
            item => [ String(item.port), format.orDash(item.banner),
                format.formatTime(item.first), format.formatTime(item.last) ]));
    },

    /* Shows the traffic series of the last 24 hours in the chart. */
    updateTraffic() {
        if (!this.built)
            return Promise.resolve();

        return Promise.all([
            api.getSeries('traffic', this.mac + '/rx', 86400, 360),
            api.getSeries('traffic', this.mac + '/tx', 86400, 360)
        ]).then(([ rx, tx ]) => {
            this.traffic_section.hidden = !(rx || tx);
            this.traffic.update(rx, tx);
        });
    },

    /* Returns the sections of the details of the device @p device, with its alerts @p open and
     * @p past, as the ones above the timeline, the ones below it and the ones after the
     * services. */
    detailSections(device, open, past) {
        const mac = this.mac;
        const randomized = (parseInt(mac.substring(0, 2), 16) & 2) !== 0;
        const vendor = vendors.vendorOf(this.vendors, mac, randomized);
        const hasFlows = this.hasFlows;
        const rows = [
            [ _('Name'), format.orDash(device.name) ],
            [ _('MAC address'), vendor ? '%s (%s)'.format(mac, vendor) : mac ],
            [ _('State'), elements.presenceBadge(device.now_online,
                device.watched) ],
            [ _('First seen'), format.formatTime(device.first_seen) ],
            [ _('Last seen'), format.formatTime(device.last_seen) ],
            [ _('Client ID'), format.orDash(device.client_id) ]
        ];

        if (device.lease)
            rows.push([ _('Lease'), _('%s until %s').format(device.lease.ip,
                format.formatTime(device.lease.expires)) ]);
        if (device.wifi)
            rows.push([ _('Wi-Fi'), _('%s, %d dBm, %d Mbit/s').format(
                format.orDash(device.wifi.ssid), device.wifi.signal_dbm,
                Math.round(device.wifi.rate_kbps / 1000)) ]);

        if (hasFlows) {
            if (device.os)
                rows.push([ _('Operating system'), flows.osCell(device.os, this.os_details) ]);
            for (const model of device.models || [])
                rows.push([ _('Model'), flows.modelText(model) ]);
        }

        const identity = E('table', { 'class': 'table' }, rows.map(([ title, value ]) =>
            E('tr', { 'class': 'tr' }, [
                E('td', { 'class': 'td left', 'width': '33%' }, [ title ]),
                E('td', { 'class': 'td left' }, [ value ])
            ])));

        const content = [
            identity,
            section(_('Names'), elements.listTable([ _('Name'), _('Source') ], device.names || [],
                item => [ item.text, sourceText(item.source) ])),
            section(_('Addresses'), historyTable(device.addrs || [],
                item => item.owner ? _('%s (owner)').format(item.ip) : item.ip)),
            section(_('Leases'), historyTable(device.leases || [], item => item.ip)),
        ];
        const rest = [
            section(_('Ports'), elements.listTable([ _('Port'), _('Since') ],
                newestFirst(device.attached),
                item => [ item.switch ? '%s / %s'.format(item.switch, item.port) : item.port,
                    format.formatTime(item.since) ]))
        ];

        const after = alerts.sections(open, past, this.readonly,
            () => this.load().then(data => this.update(data)));

        return [ content, rest, after ];
    },

    /* Returns the settings: the notes, the thresholds of the traffic alerts and the buttons. */
    settings() {
        const mac = this.mac;

        return E('div', {}, [
            E('div', { 'class': 'cbi-section' }, [
                E('h3', {}, [ _('Notes') ]),
                E('div', { 'class': 'cbi-section-node' }, [
                    valueField(_('Name'), this.name),
                    valueField(_('Description'), this.description),
                    valueField(_('Watch this device'), this.watched,
                        E('div', { 'class': 'cbi-checkbox' }, [ this.watched ]),
                        _('Alert when it goes offline.'))
                ])
            ]),
            E('div', { 'class': 'cbi-section' }, [
                E('h3', {}, [ _('Traffic alerts') ]),
                E('div', { 'class': 'cbi-section-descr' }, [ _('Rates in Mbit/s from which this device alerts, and the severity of the alerts, instead of the global ones. Leave a field empty or choose the default to use the global value. The rate is all the routed traffic of the device. To silence the device, ignore its alerts.') ]),
                E('div', { 'class': 'cbi-section-node' },
                    api.TRAFFIC_FIELDS.map(([ , title ], index) =>
                        valueField(title, this.traffic_inputs[index]))
                        .concat(valueField(_('Severity'), this.traffic_severity)))
            ]),
            E('div', { 'class': 'right marmot-actions' }, [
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
                    'click': ui.createHandlerFn(this, 'saveDevice')
                }, [ _('Save') ])
            ])
        ]);
    },

    /* Saves the name, the watched flag, the description and the thresholds and the severity of
     * the traffic alerts of the device. An empty threshold is sent as 0, which clears it, and
     * the default severity as an empty string, which does the same. */
    saveDevice() {
        const traffic = this.traffic_inputs;
        const limits = traffic.map(input => input.value === '' ? 0 : Number(input.value));

        /* An empty field clears the threshold, a typed one must be from 1 to 100000. */
        if (traffic.some((input, i) => input.value !== '' &&
            (!Number.isInteger(limits[i]) || limits[i] < 1 || limits[i] > 100000)))
            return Promise.resolve(elements.notify(
                _('A traffic threshold must be a whole number from 1 to 100000.'), 'danger'));

        return api.callDeviceSet(this.mac, this.name.value, this.watched.checked,
            this.description.value, ...limits, this.traffic_severity.value).then(() => {
            elements.notify(_('The device was saved.'), 'info');
            return this.load().then(data => this.update(data));
        }).catch(e => elements.notify(
            _('The device could not be changed: %s').format(api.errorText(e)), 'danger'));
    },

    /* Asks before all alerts of the device @p mac are ignored. */
    confirmIgnore(mac) {
        ui.showModal(_('Ignore alerts'), [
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
        return api.callIgnoreAdd(undefined, { kind: 'mac', mac }).then(() => {
            ui.hideModal();
            elements.notify(
                _('The alerts of %s are ignored.').format(mac), 'info');
        }).catch(e => {
            ui.hideModal();
            elements.notify(_('The ignore rule could not be added: %s').format(api.errorText(e)),
                'danger');
        });
    },

    /* Asks before the device @p mac is forgotten. */
    confirmForget(mac) {
        ui.showModal(_('Forget device'), [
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

    /* Forgets the device @p mac and goes to the list of devices. */
    handleForget(mac) {
        return api.callForgetDevice(mac).then(() => {
            location.assign(L.url('admin/services/marmot/devices'));
        }).catch(e => {
            ui.hideModal();
            elements.notify(_('The device could not be forgotten: %s').format(api.errorText(e)),
                'danger');
        });
    },

    handleSaveApply: null,
    handleSave: null,
    handleReset: null
});
