'use strict';
'require baseclass';
'require form';
'require uci';

/* Adds the number option @p name to the tab @p tab of @p section, from @p min to @p max (0 for
 * no maximum), and describes it with @p text, the range and the @p fallback that the daemon
 * uses. */
function addNumber(section, tab, name, title, text, min, max, fallback) {
    const o = section.taboption(tab, form.Value, name, title,
        text + ' ' + (max ? _('From %d to %d.').format(min, max) : _('At least %d.').format(min)));

    o.datatype = max ? 'and(uinteger,range(%d,%d))'.format(min, max)
        : 'and(uinteger,min(%d))'.format(min);
    o.placeholder = fallback;
    o.optional = true;

    return o;
}

/* Makes the option @p o an option of the section of the module @p module. The section is made
 * when it is first changed, because uci.set ignores a section that does not exist. */
function inModule(o, module) {
    const write = o.write;

    o.ucisection = module;
    o.write = function(section_id, value) {
        if (uci.get('marmot', module) == null)
            uci.add('marmot', 'module', module);

        return write.call(this, section_id, value);
    };

    return o;
}

/* Adds the number option @p name of the module @p module to the Advanced tab of @p section. */
function addModuleNumber(section, module, name, title, text, min, max, fallback) {
    return inModule(addNumber(section, 'advanced', name, title, text, min, max, fallback), module);
}

/* Adds the switch @p name of the module @p module to the Advanced tab of @p section, which is on
 * by default unless @p fallback is false. */
function addModuleFlag(section, module, name, title, text, fallback = true) {
    const o = section.taboption('advanced', form.Flag, name, title, text);

    o.default = fallback ? o.enabled : o.disabled;

    return inModule(o, module);
}

/* Adds a heading with the title @p title to the Advanced tab of @p section. */
function addHeading(section, name, title) {
    const o = section.taboption('advanced', form.DummyValue, '_heading_' + name);

    o.render = () => E('h4', {}, [ title ]);
}

return baseclass.extend({
    addNumber,
    inModule,
    addModuleNumber,
    addModuleFlag,
    addHeading
});
