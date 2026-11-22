'use strict';
'require baseclass';
'require form';
'require marmot.elements as elements';

/* The longest name of a switch, which is the name of its section. */
const MAX_SWITCH_NAME = 64;

/* Returns the value of the option that this is, for a cell of the grid, or its placeholder (the
 * default) if it is not set. */
function defaultText(section_id) {
    return '%h'.format(this.cfgvalue(section_id) ?? this.placeholder);
}

/* Adds the list of the switches of the module snmp to the Switches tab of @p s. */
function add(s) {
    const o = s.taboption('switches', form.SectionValue, '_switches', form.GridSection,
        'snmp_target');
    const n = o.subsection;

    n.addremove = true;
    n.anonymous = false;
    n.nodescriptions = true;
    n.addbtntitle = _('Add switch');
    elements.namePlaceholder(n, _('Name'));
    n.modaltitle = section_id => _('Switch') + ' » ' + section_id;
    n.description = _('The managed switches that the module snmp polls. The name of a row is the ' +
        'name of the switch in Marmot.');

    // The name is the name of the section, which the form checks as a name in the configuration.
    const add = n.handleAdd;

    n.handleAdd = function(ev, name) {
        if (name && name.length > MAX_SWITCH_NAME) {
            elements.notify(_('The name can have at most %d characters.').format(MAX_SWITCH_NAME),
                'warning');
            return null;
        }

        return add.call(this, ev, name);
    };

    let f = n.option(form.Value, 'address', _('Address'),
        _('The IPv4 or IPv6 address of the switch, not a host name.'));
    f.datatype = 'ipaddr("nomask")';
    f.rmempty = false;

    f = n.option(form.Value, 'community', _('Community'),
        _('The SNMPv2c community, for reading. It travels in clear text.'));
    f.rmempty = false;
    f.modalonly = true;

    f = n.option(form.Value, 'port', _('Port'), _('The UDP port of the agent.'));
    f.datatype = 'range(1,65535)';
    f.placeholder = '161';
    f.textvalue = defaultText;
    f.optional = true;

    f = n.option(form.Value, 'interval_s', _('Interval'),
        _('Seconds from the end of a poll to the start of the next. From %d to %d.')
            .format(10, 120));
    f.datatype = 'and(uinteger,range(10,120))';
    f.placeholder = '60';
    f.textvalue = defaultText;
    f.optional = true;
}

return baseclass.extend({
    add
});
