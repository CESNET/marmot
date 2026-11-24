'use strict';
'require baseclass';
'require form';
'require marmot.api as api';
'require marmot.config.modules as modules';
'require marmot.elements as elements';
'require marmot.format as format';

/* The longest id of a list, which is the name of its section. */
const MAX_LIST_ID = 60;

/* The most bytes of the readable name of a list. */
const MAX_LIST_NAME_BYTES = 64;

/* The page of Spamhaus DROP, with its terms, and its lists. */
const DROP_PAGE = 'https://www.spamhaus.org/blocklists/do-not-route-or-peer/';
const DROP_URL = 'https://www.spamhaus.org/drop/drop.txt';
const DROP_V6_URL = 'https://www.spamhaus.org/drop/dropv6.txt';

/* Checks that @p value, the readable name of a list, is at most MAX_LIST_NAME_BYTES bytes in
 * UTF-8, which is what the daemon counts. */
function validName(section_id, value) {
    return new TextEncoder().encode(value).length <= MAX_LIST_NAME_BYTES ||
        _('Expecting: %s').format(_('at most %d bytes').format(MAX_LIST_NAME_BYTES));
}

/* Returns the readable name of the list that this option is of, for a cell of the grid, or its
 * id if it has none. */
function nameText(section_id) {
    return '%h'.format(this.cfgvalue(section_id) || section_id);
}

return baseclass.extend({
    counters: {},

    /* Takes the counters of the module flows from the status @p status that marmotd reported.
     * Without the daemon there are none. */
    setCounters(status) {
        const flows = (status.modules || []).find(module => module.name === 'flows');

        this.counters = (flows && flows.counters) || {};
    },

    /* Adds the list of the blocklists of the module flows to the Blocklists tab of @p s. */
    add(s) {
        const o = s.taboption('blocklists', form.SectionValue, '_blocklists', form.GridSection,
            'blocklist');
        const n = o.subsection;

        n.addremove = true;
        n.anonymous = false;
        n.nodescriptions = true;
        n.addbtntitle = _('Add list');
        elements.namePlaceholder(n, _('Name'));
        n.modaltitle = section_id => _('Blocklist') + ' » ' + section_id;
        // The state of the module comes first, filled in by modules.update(). It holds the
        // reasons why a list failed.
        n.description = modules.stateMarkup('flows') +
            ('<p>%s</p><p>%s<br />IPv4: <code>%h</code><br />IPv6: <code>%h</code><br />%s</p>' +
                '<p>%s</p>').format(
                    _('Marmot can raise the alert "Contact with a listed address" when a device ' +
                        'talks to an address on an IP blocklist. No list is set up by default.'),
                    _('A good start is %s by The Spamhaus Project, a free list of networks used ' +
                        'by spammers and cyber criminals:').format(
                        '<a href="%h" target="_blank" rel="noreferrer">Spamhaus DROP</a>'
                            .format(DROP_PAGE)),
                    DROP_URL, DROP_V6_URL,
                    _('To use one, add a list and choose it in the URL field. Spamhaus asks not ' +
                        'to download it more than once a day, which is the default interval.'),
                    _('Any other plain text list with one address or prefix per line works too. ' +
                        'Follow its terms.'));

        // The name is the name of the section, which the form checks for its characters.
        const add = n.handleAdd;

        n.handleAdd = function(ev, name) {
            if (name && name.length > MAX_LIST_ID) {
                elements.notify(_('The name can have at most %d characters.').format(MAX_LIST_ID),
                    'warning');
                return null;
            }

            return add.call(this, ev, name);
        };

        let f = n.option(form.Flag, 'enabled', _('Enabled'));
        f.default = f.enabled;
        f.editable = true;

        f = n.option(form.Value, 'name', _('Readable name'),
            _('The name in the alerts. At most %d bytes.').format(MAX_LIST_NAME_BYTES));
        f.placeholder = _('the name of the row');
        f.optional = true;
        f.validate = validName;
        f.textvalue = nameText;

        f = n.option(form.Value, 'url', _('URL'),
            _('Starting with http:// or https://. Redirects are not followed. A list over http ' +
                'can be changed on the way.'));
        f.value(DROP_URL, _('Spamhaus DROP'));
        f.value(DROP_V6_URL, _('Spamhaus DROP IPv6'));
        f.rmempty = false;
        f.modalonly = true;
        f.validate = (section_id, value) => /^https?:\/\/\S+$/.test(value) ||
            _('Expecting: %s').format(_('an address starting with http:// or https://'));

        f = n.option(form.ListValue, 'severity', _('Severity'),
            _('Severity of the alerts about contact with the list.'));
        for (const [ name, title ] of api.SEVERITIES)
            f.value(name, title);
        f.default = 'critical';
        f.modalonly = true;

        f = n.option(form.Value, 'interval_h', _('Interval'),
            _('Hours between the downloads. From %d to %d.').format(1, 168));
        f.datatype = 'and(uinteger,range(1,168))';
        f.placeholder = '24';
        f.optional = true;
        f.modalonly = true;

        f = n.option(form.DummyValue, '_state', _('State'));
        // The cell of the list and the dialog show the same, which updateState() refreshes.
        f.renderWidget = f.textvalue = section_id => E('span', {
            'class': 'marmot-blocklist-state',
            'data-list': section_id
        }, [ this.stateText(section_id) ]);
    },

    /* Returns how the list @p id is doing, as text. */
    stateText(id) {
        const prefix = 'blocklist_' + id + '_';
        const entries = this.counters[prefix + 'entries'];
        const parts = [ entries === undefined
            ? _('not loaded')
            : _('%d entries, %s old').format(entries,
                format.formatDuration((this.counters[prefix + 'age_min'] || 0) * 60)) ];

        if (this.counters[prefix + 'left_out'])
            parts.push(_('%d left out').format(this.counters[prefix + 'left_out']));

        if (this.counters[prefix + 'failed'])
            parts.push(_('the last download failed'));

        return parts.join(', ');
    },

    /* Shows the state of every list row. */
    updateState() {
        for (const el of document.querySelectorAll('.marmot-blocklist-state'))
            el.textContent = this.stateText(el.getAttribute('data-list'));
    }
});
