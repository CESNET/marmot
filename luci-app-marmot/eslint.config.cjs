// CommonJS, so that @eslint/js is found through NODE_PATH in the environment of pre-commit.
const js = require('@eslint/js');

/* Declares the name that each "'require ...'" line of a LuCI module binds, "'require ui'" binds
 * ui and "'require marmot.format as format'" binds format, by a global comment at the end of the
 * line, so that the lines and columns of the messages stay right. */
const luci = {
    processors: {
        require: {
            preprocess(text) {
                return [ text.replace(/^'require ([\w.]+)(?: as (\w+))?';$/gm,
                    (line, module, alias) =>
                        '%s /* global %s */'.replace('%s', line).replace('%s',
                            alias || module.split('.').pop())) ];
            },
            postprocess(messages) {
                return messages.flat();
            },
            supportsAutofix: true
        }
    }
};

module.exports = [
    js.configs.recommended,
    {
        files: [ '**/*.js' ],
        plugins: { luci },
        processor: 'luci/require',
        languageOptions: {
            ecmaVersion: 2022,
            // A LuCI module is a script whose top level returns the module.
            sourceType: 'script',
            parserOptions: { ecmaFeatures: { globalReturn: true } },
            globals: {
                // The globals of LuCI.
                _: 'readonly',
                E: 'readonly',
                L: 'readonly',
                N_: 'readonly',
                // The globals of the browser that the views use.
                document: 'readonly',
                window: 'readonly',
                getComputedStyle: 'readonly',
                ResizeObserver: 'readonly',
                location: 'readonly',
                fetch: 'readonly',
                setTimeout: 'readonly',
                URLSearchParams: 'readonly',
                TextEncoder: 'readonly'
            }
        },
        rules: {
            // The "'require ...'" lines are directives of the LuCI loader.
            'no-unused-expressions': 'off',
            'no-unused-vars': [ 'error', { args: 'none' } ]
        }
    }
];
