package org.python.core;

import java.util.Map;
import java.util.TreeMap;

import org.python.util.PythonInterpreter;

/**
 * Import scenarios whose outcomes must not depend on whether a {@link JavaClassAuthorizer} is installed (as long as
 * it permits the import). Shared by {@link ImportAuthorizationStandaloneTest} (original importer, nothing installed)
 * and {@link ImportAuthorizationTest} (authorizer installed).
 */
final class ImportAuthorizationScenarios {

    private ImportAuthorizationScenarios() {}

    /** Python definitions available to every scenario script. */
    static final String PRELUDE = lines(
            "import sys, imp, java.lang",
            "results = {}",
            "def describe(value):",
            "    return getattr(value, '__name__', repr(value))",
            "def outcome(key, action):",
            "    try:",
            "        results[key] = 'ok:' + describe(action())",
            "    except BaseException as e:",
            "        results[key] = '%s:%s' % (type(e).__name__, e)",
            "    except java.lang.Throwable as e:",
            "        results[key] = '%s:%s' % (e.getClass().getSimpleName(), e.getMessage())",
            // A valid, sized fromlist that answers differently on the second iteration.
            "class Fromlist(object):",
            "    def __init__(self, names):",
            "        self.names = names",
            "        self.len_calls = 0",
            "        self.iter_calls = 0",
            "    def __len__(self):",
            "        self.len_calls += 1",
            "        return len(self.names)",
            "    def __iter__(self):",
            "        self.iter_calls += 1",
            "        return iter(self.names if self.iter_calls == 1 else ['__no_such_name__'])",
            "def stateful(key, name, names):",
            "    fromlist = Fromlist(names)",
            "    outcome(key, lambda: __import__(name, None, None, fromlist))",
            "    results[key + '.calls'] = 'len=%d iter=%d' % (fromlist.len_calls, fromlist.iter_calls)",
            "def package(name, path=True, **attributes):",
            "    module = imp.new_module(name)",
            "    if path:",
            "        module.__path__ = []",
            "    for key, value in attributes.items():",
            "        setattr(module, key, value)",
            "    sys.modules[name] = module",
            "    return module",
            // relpkg contains modules named like the Java package java.lang; otherpkg contains nothing.
            "package('relpkg')",
            "package('relpkg.child', path=False, marker='relpkg.child')",
            "package('relpkg.java')",
            "package('relpkg.java.lang')",
            "package('relpkg.java.lang.Thread', path=False, marker='relpkg.java.lang.Thread')",
            "package('otherpkg')",
            "IN_RELPKG = {'__name__': 'relpkg.mod', '__package__': 'relpkg'}",
            "IN_OTHERPKG = {'__name__': 'otherpkg.mod', '__package__': 'otherpkg'}",
            // Put the Java class in sys.modules under its own name, as any earlier import does.
            "import java.lang.Thread");

    /** Scenarios that do not depend on authorization at all, other than the Java class import being permitted. */
    static final String SCENARIOS = lines(
            // Stateful sized fromlist: one __len__ (ImportFunction) and one iteration (ensureFromList).
            "stateful('fromlist.python', 'os', ['path'])",
            "stateful('fromlist.javaPackage', 'java.lang', ['Thread'])",
            "stateful('fromlist.javaClass', 'java.lang.Thread', ['currentThread'])",
            "stateful('fromlist.relative', 'relpkg.child', ['marker'])",
            "outcome('fromlist.unsizedGenerator', lambda: __import__('os', None, None, (n for n in ['path'])))",
            "outcome('fromlist.nonString', lambda: __import__('os', None, None, [1]))",
            "outcome('fromlist.none', lambda: __import__('os.path', None, None, None))",
            "outcome('fromlist.star', lambda: __import__('java.util', None, None, ['*']))",
            // Argument validation, positional and keyword handling.
            "outcome('args.none', lambda: __import__())",
            "outcome('args.intName', lambda: __import__(1))",
            "outcome('args.unknownKeyword', lambda: __import__('os', bogus=1))",
            "outcome('args.duplicateKeyword', lambda: __import__('os', name='os'))",
            "outcome('args.tooMany', lambda: __import__('os', None, None, None, -1, 1))",
            "outcome('args.positional', lambda: __import__('os.path', None, None, ['sep'], 0))",
            "outcome('args.keywords', lambda: __import__(name='os.path', globals=None, locals=None, fromlist=['sep'], level=0))",
            "outcome('args.mixed', lambda: __import__('java.lang.Thread', fromlist=['currentThread'], level=0))",
            "outcome('name.unicode', lambda: __import__(u'java.lang.Thread', None, None, [u'currentThread']))",
            "outcome('name.unicodeNonAscii', lambda: __import__(u'os\\xe9'))",
            "outcome('name.strNonAscii', lambda: __import__('os\\xe9'))",
            "outcome('name.empty', lambda: __import__(''))",
            "outcome('name.filename', lambda: __import__('a/b'))",
            "outcome('name.missing', lambda: __import__('no_such_module_xyz'))",
            "outcome('name.missingJava', lambda: __import__('java.lang.NoSuchClassXyz'))",
            "outcome('level.string', lambda: __import__('os', None, None, None, 'x'))",
            "outcome('level.float', lambda: __import__('os', None, None, None, 1.5))",
            "outcome('level.minus2', lambda: __import__('os', IN_RELPKG, None, None, -2))",
            "outcome('level.beyondTop', lambda: __import__('os', IN_RELPKG, None, None, 5))",
            // Package metadata.
            "outcome('package.nonString', lambda: __import__('child', {'__package__': 1}, None, None, 1))",
            "outcome('package.emptyExplicit', lambda: __import__('child', {'__package__': ''}, None, None, 1))",
            "outcome('package.emptyImplicit', lambda: __import__('os', {'__package__': ''}, None, None, -1))",
            "outcome('package.noPackageLevel1', lambda: __import__('child', {'__name__': 'toplevel'}, None, None, 1))",
            "outcome('package.pathNotList', lambda: __import__('child', {'__name__': 'relpkg.x', '__path__': 'x'}, None, ['marker'], 1))",
            "outcome('package.pathList', lambda: __import__('child', {'__name__': 'relpkg', '__path__': []}, None, ['marker'], 1))",
            "outcome('package.notLoaded', lambda: __import__('child', {'__package__': 'missingpkg'}, None, None, 1))",
            "outcome('package.emptyNameLevel1', lambda: __import__('', IN_RELPKG, None, ['child'], 1))",
            // Relative and absolute resolution.
            "outcome('relative.implicit', lambda: __import__('child', IN_RELPKG, None, ['marker'], -1).marker)",
            "outcome('relative.explicit', lambda: __import__('child', IN_RELPKG, None, ['marker'], 1).marker)",
            "outcome('relative.collisionImplicit', lambda: __import__('java.lang.Thread', IN_RELPKG, None, ['marker'], -1).marker)",
            "outcome('relative.collisionExplicit', lambda: __import__('java.lang.Thread', IN_RELPKG, None, ['marker'], 1).marker)",
            "outcome('relative.collisionTop', lambda: __import__('java.lang.Thread', IN_RELPKG, None, None, -1).__name__)",
            "outcome('absolute.collision', lambda: __import__('java.lang.Thread', IN_RELPKG, None, ['currentThread'], 0))",
            "outcome('absolute.fallback', lambda: __import__('java.lang.Thread', IN_OTHERPKG, None, ['currentThread'], -1))",
            "outcome('absolute.noFallbackForExplicit', lambda: __import__('java.lang.Thread', IN_OTHERPKG, None, ['currentThread'], 1))",
            "outcome('absolute.python', lambda: __import__('os.path', None, None, ['sep']))",
            "outcome('absolute.javaPackage', lambda: __import__('java.util.concurrent', None, None, ['locks']))",
            "outcome('statement.importClass', lambda: (exec_('import java.lang.Thread as T'), 'T')[1])",
            "outcome('statement.fromClass', lambda: (exec_('from java.lang.Thread import currentThread'), 'f')[1])",
            "outcome('statement.relative', lambda: (exec_('from . import child', IN_RELPKG), 'r')[1])");

    /** Runs {@link #SCENARIOS} on a fresh system state and returns the outcomes by key. */
    static Map<String, String> run() {
        return run(new PySystemState(), SCENARIOS, null);
    }

    /** Runs {@link #PRELUDE}, then {@code afterPrelude} (if any), then {@code script}. */
    static Map<String, String> run(PySystemState sys, String script, Runnable afterPrelude) {
        PythonInterpreter interpreter = new PythonInterpreter(null, sys);
        try {
            interpreter.exec(PRELUDE + "\n"
                    + "def exec_(source, scope=None):\n"
                    + "    exec source in (dict(scope) if scope else {})\n");
            if (afterPrelude != null) {
                afterPrelude.run();
            }
            interpreter.exec(script);
            Map<String, String> results = new TreeMap<>();
            PyObject dict = interpreter.get("results");
            for (PyObject key : dict.asIterable()) {
                results.put(key.toString(), dict.__finditem__(key).toString());
            }
            return results;
        } finally {
            interpreter.cleanup();
        }
    }

    /** The outcomes of {@link #SCENARIOS} with Jython's original importer. */
    static Map<String, String> expected() {
        Map<String, String> expected = new TreeMap<>();
        expected.put("absolute.collision", "ok:Thread");
        expected.put("absolute.fallback", "ok:Thread");
        expected.put("absolute.javaPackage", "ok:java.util.concurrent");
        expected.put("absolute.noFallbackForExplicit", "ImportError:No module named otherpkg.java");
        expected.put("absolute.python", "ok:posixpath");
        expected.put("args.duplicateKeyword", "TypeError:keyword parameter 'name' was given by position and by name");
        expected.put("args.intName", "TypeError:argument 1: expected string, int found");
        expected.put("args.keywords", "ok:posixpath");
        expected.put("args.mixed", "ok:Thread");
        expected.put("args.none", "TypeError:__import__() takes 1-5 arguments (0 given)");
        expected.put("args.positional", "ok:posixpath");
        expected.put("args.tooMany", "TypeError:__import__() takes 1-5 arguments (6 given)");
        expected.put("args.unknownKeyword", "TypeError:'bogus' is an invalid keyword argument for this function");
        expected.put("fromlist.javaClass", "ok:Thread");
        expected.put("fromlist.javaClass.calls", "len=1 iter=1");
        expected.put("fromlist.javaPackage", "ok:java.lang");
        expected.put("fromlist.javaPackage.calls", "len=1 iter=1");
        expected.put("fromlist.nonString", "TypeError:Item in ``from list'' not a string");
        expected.put("fromlist.none", "ok:os");
        expected.put("fromlist.python", "ok:os");
        expected.put("fromlist.python.calls", "len=1 iter=1");
        expected.put("fromlist.relative", "ok:relpkg.child");
        expected.put("fromlist.relative.calls", "len=1 iter=1");
        expected.put("fromlist.star", "ok:java.util");
        expected.put("fromlist.unsizedGenerator", "TypeError:object of type 'generator' has no len()");
        expected.put("level.beyondTop", "ValueError:Attempted relative import beyond toplevel package");
        expected.put("level.float", "ok:os");
        expected.put("level.minus2", "ok:os");
        expected.put("level.string", "TypeError:an integer is required");
        expected.put("name.empty", "ValueError:Empty module name");
        expected.put("name.filename", "ImportError:Import by filename is not supported.");
        expected.put("name.missing", "ImportError:No module named no_such_module_xyz");
        expected.put("name.missingJava", "ImportError:No module named NoSuchClassXyz");
        expected.put("name.strNonAscii", "ImportError:No module named os\u00e9");
        expected.put("name.unicode", "ok:Thread");
        expected.put("name.unicodeNonAscii", "UnicodeEncodeError:'ascii' codec can't encode character u'\\xe9' in position 2: ordinal not in range(128)");
        expected.put("package.emptyExplicit", "SystemError:Parent module '' not loaded, cannot perform relative import");
        expected.put("package.emptyImplicit", "ok:os");
        expected.put("package.emptyNameLevel1", "ok:relpkg");
        expected.put("package.noPackageLevel1", "ValueError:Attempted relative import in non-package");
        expected.put("package.nonString", "ValueError:__package__ set to non-string");
        expected.put("package.notLoaded", "SystemError:Parent module 'missingpkg' not loaded, cannot perform relative import");
        expected.put("package.pathList", "ok:relpkg.child");
        expected.put("package.pathNotList", "ok:relpkg.child");
        expected.put("relative.collisionExplicit", "ok:'relpkg.java.lang.Thread'");
        expected.put("relative.collisionImplicit", "ok:'relpkg.java.lang.Thread'");
        expected.put("relative.collisionTop", "ok:'relpkg.java'");
        expected.put("relative.explicit", "ok:'relpkg.child'");
        expected.put("relative.implicit", "ok:'relpkg.child'");
        expected.put("statement.fromClass", "ok:'f'");
        expected.put("statement.importClass", "ok:'T'");
        expected.put("statement.relative", "ok:'r'");
        return expected;
    }

    static String lines(String... lines) {
        StringBuilder text = new StringBuilder();
        for (String line : lines) {
            text.append(line).append('\n');
        }
        return text.toString();
    }
}
