'use strict';
'require baseclass';
'require uci';
'require marmot.config.modules as modules';
'require marmot.elements as elements';

/* Returns why a section cannot be called @p name, of at most @p max characters (0 for no limit), or
 * null if it can. */
function problemOf(name, max) {
    if (max && name.length > max)
        return _('The name can have at most %d characters.').format(max);

    // A module may have no section yet, and its settings would go to the one of that name.
    if (uci.get('marmot', name) != null || name === 'main' || modules.known(name))
        return _('The name "%s" is already used in the configuration.').format(name);

    return null;
}

return baseclass.extend({
    /* Makes the add box of the named sections of @p section refuse a name that is longer than
     * @p max characters (0 for no limit) or is taken. The form checks the characters only, and
     * adding a section of a name that is taken would change the type of that section. */
    check(section, max) {
        const add = section.handleAdd;

        section.handleAdd = function(ev, name) {
            const problem = problemOf(name, max);

            if (problem) {
                elements.notify(problem, 'warning');
                return null;
            }

            return add.call(this, ev, name);
        };
    }
});
