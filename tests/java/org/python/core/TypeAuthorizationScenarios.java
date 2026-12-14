package org.python.core;

import java.util.Map;
import java.util.TreeMap;

import org.python.util.PythonInterpreter;

/**
 * Java type operations whose outcomes must not depend on whether a {@link JavaClassAuthorizer} is installed (as long
 * as it permits them). Shared by {@link TypeAuthorizationStandaloneTest} (nothing installed) and
 * {@link TypeAuthorizationTest} (authorizer installed).
 */
public final class TypeAuthorizationScenarios {

    private TypeAuthorizationScenarios() {}

    /** Fixture with static members, constructors, a nested type and instance members. */
    public static class Fixture {

        public static String NAME = "field";
        public static final int CONSTANT = 7;
        public int value;

        public Fixture() {}

        public Fixture(int value) {
            this.value = value;
        }

        public static String staticMethod() {
            return "static";
        }

        public static String overloaded(int value) {
            return "int";
        }

        public static String overloaded(String value) {
            return "string";
        }

        public String instanceMethod() {
            return "instance";
        }

        public static class Nested {

            public static String hello() {
                return "nested";
            }
        }
    }

    /** Inherits the static members of {@link Fixture}. */
    public static class Child extends Fixture {

        public Child() {}
    }

    /** Returns instances of {@link Fixture} without naming it. */
    public static class Factory {

        public static Fixture make() {
            return new Fixture(3);
        }
    }

    /** A Java {@link PyObject} type, constructed through {@code __new__} rather than {@code __init__}. */
    public static class PyFixture extends PyObject {

        public PyFixture() {}
    }

    static final String FIXTURE = Fixture.class.getName();

    /** Python definitions available to every scenario script. */
    static final String PRELUDE = ImportAuthorizationScenarios.lines(
            "import java.lang",
            "from org.python.core import TypeAuthorizationScenarios as S",
            "Fixture, Child, Factory, PyFixture = S.Fixture, S.Child, S.Factory, S.PyFixture",
            "results = {}",
            "def describe(value):",
            "    return value if isinstance(value, (str, unicode, int)) else type(value).__name__",
            "def outcome(key, action):",
            "    try:",
            "        results[key] = 'ok:%s' % (describe(action()),)",
            "    except java.lang.SecurityException as e:",
            "        results[key] = 'SecurityException:%s' % e.getMessage()",
            "    except BaseException as e:",
            "        results[key] = '%s:%s' % (type(e).__name__, e)",
            "    except java.lang.Throwable as e:",
            "        results[key] = '%s:%s' % (e.getClass().getSimpleName(), e.getMessage())",
            "def setter(target, name, value):",
            "    def action():",
            "        setattr(target, name, value)",
            "        return 'set'",
            "    return action",
            "def deleter(target, name):",
            "    def action():",
            "        delattr(target, name)",
            "        return 'deleted'",
            "    return action",
            "class Sub(Fixture):",
            "    pass",
            "class SubWithInit(Fixture):",
            "    def __init__(self):",
            "        pass",
            "class SubCallingSuper(Fixture):",
            "    def __init__(self):",
            "        Fixture.__init__(self, 4)",
            // Python subclasses of Python subclasses: their proxies extend the proxy of the Python base.
            "class SubSub(Sub):",
            "    pass",
            "class SubSubInit(Sub):",
            "    def __init__(self):",
            "        pass",
            "class SubSubExplicit(Sub):",
            "    def __init__(self):",
            "        Fixture.__init__(self, 6)",
            "class SubSubSuper(SubCallingSuper):",
            "    pass",
            "class SubSubSub(SubSub):",
            "    pass",
            "class ChildSub(Child):",
            "    pass",
            "class Task(java.lang.Runnable):",
            "    def run(self):",
            "        pass",
            "class SubTask(Task):",
            "    pass",
            // References and members resolved before the scenarios run (by "trusted" code).
            "resolved_static = Fixture.staticMethod",
            "resolved_overloaded = Fixture.overloaded",
            "resolved_field = Fixture.__dict__['NAME']",
            "resolved_nested = Fixture.Nested",
            "resolved_get_methods = Fixture.getMethods",
            // A static field descriptor reused by a Python class reads the Java field through that class.
            "class Holder(object):",
            "    name = resolved_field",
            "instance = Factory.make()");

    /** Every protected operation, plus type metadata, introspection bypasses and instance operations. */
    static final String SCENARIOS = ImportAuthorizationScenarios.lines(
            // Static attribute lookup on the type
            "outcome('attr.staticMethod', lambda: Fixture.staticMethod())",
            "outcome('attr.overloadedInt', lambda: Fixture.overloaded(1))",
            "outcome('attr.overloadedString', lambda: Fixture.overloaded('a'))",
            "outcome('attr.field', lambda: Fixture.NAME)",
            "outcome('attr.constant', lambda: Fixture.CONSTANT)",
            "outcome('attr.nested', lambda: Fixture.Nested)",
            "outcome('attr.unboundInstanceMethod', lambda: Fixture.instanceMethod(instance))",
            "outcome('attr.getattr', lambda: getattr(Fixture, 'staticMethod')())",
            "outcome('attr.getattrDefault', lambda: getattr(Fixture, 'NAME', 'default'))",
            "outcome('attr.typeGetattribute', lambda: type.__getattribute__(Fixture, 'NAME'))",
            "outcome('attr.classReflection', lambda: len(Fixture.getMethods()) > 0)",
            "outcome('attr.missing', lambda: Fixture.no_such_attribute)",
            // Python type metadata is not a Java type operation
            "outcome('meta.name', lambda: Fixture.__name__)",
            "outcome('meta.module', lambda: Fixture.__module__)",
            "outcome('meta.repr', lambda: repr(Fixture).startswith('<type'))",
            "outcome('meta.isinstance', lambda: isinstance(instance, Fixture))",
            "outcome('meta.issubclass', lambda: issubclass(Child, Fixture))",
            "outcome('meta.mro', lambda: len(Fixture.__mro__))",
            "outcome('meta.dict', lambda: 'staticMethod' in Fixture.__dict__)",
            // Constructors
            "outcome('ctor.noArgs', lambda: Fixture())",
            "outcome('ctor.args', lambda: Fixture(5).value)",
            "outcome('ctor.dunderCall', lambda: Fixture.__call__())",
            "outcome('ctor.pyObject', lambda: PyFixture())",
            "outcome('ctor.subclass', lambda: Sub())",
            "outcome('ctor.subclassInit', lambda: SubWithInit().instanceMethod())",
            "outcome('ctor.subclassSuper', lambda: SubCallingSuper().value)",
            "outcome('ctor.multiLevel', lambda: SubSub())",
            "outcome('ctor.multiLevelImplicitInit', lambda: SubSubInit())",
            "outcome('ctor.multiLevelExplicitInit', lambda: SubSubExplicit().value)",
            "outcome('ctor.multiLevelInheritedInit', lambda: SubSubSuper().value)",
            "outcome('ctor.threeLevels', lambda: SubSubSub())",
            "outcome('ctor.javaSubclassSubclass', lambda: ChildSub())",
            "outcome('ctor.interfaceOnly', lambda: Task())",
            "outcome('ctor.interfaceOnlyMultiLevel', lambda: SubTask())",
            // Inherited static members, through a type that is not the declaring type
            "outcome('inherited.staticMethod', lambda: Child.staticMethod())",
            "outcome('inherited.field', lambda: Child.NAME)",
            "outcome('inherited.constructor', lambda: Child())",
            // Previously resolved members and types
            "outcome('resolved.staticMethod', lambda: resolved_static())",
            "outcome('resolved.overloaded', lambda: resolved_overloaded(2))",
            "outcome('resolved.fieldGet', lambda: Holder.name)",
            "outcome('resolved.fieldGetInstance', lambda: Holder().name)",
            "outcome('resolved.nested', lambda: resolved_nested.hello())",
            "outcome('resolved.classReflection', lambda: len(resolved_get_methods()) > 0)",
            // Introspection paths that bypass type attribute lookup
            "outcome('bypass.objectGetattribute', lambda: object.__getattribute__(Fixture, 'staticMethod')(None))",
            "outcome('bypass.dict', lambda: Fixture.__dict__['staticMethod'].__call__(None))",
            "outcome('bypass.dictField', lambda: type('H', (object,), {'f': Fixture.__dict__['NAME']}).f)",
            // Instances of the type
            "outcome('instance.method', lambda: instance.instanceMethod())",
            "outcome('instance.field', lambda: instance.value)",
            "outcome('instance.staticMethod', lambda: instance.staticMethod())",
            "outcome('instance.staticField', lambda: instance.NAME)",
            "outcome('instance.type', lambda: type(instance).staticMethod())",
            // Modification of the type (restored afterwards when it succeeds)
            "outcome('set.staticField', setter(Fixture, 'NAME', 'field'))",
            "outcome('set.newAttribute', setter(Fixture, 'added_by_script', 1))",
            "outcome('del.newAttribute', deleter(Fixture, 'added_by_script'))",
            "outcome('set.typeSetattr', lambda: type.__setattr__(Fixture, 'NAME', 'field'))");

    /** Runs {@link #PRELUDE}, then {@code afterPrelude}, then {@code script}, on a new interpreter. */
    static Map<String, String> run(PySystemState state, String script, Runnable afterPrelude) {
        PythonInterpreter interpreter = new PythonInterpreter(null, state);
        try {
            interpreter.exec(PRELUDE);
            if (afterPrelude != null) {
                afterPrelude.run();
            }
            interpreter.exec(script);
            Map<String, String> results = new TreeMap<>();
            PyDictionary dict = (PyDictionary) interpreter.get("results");
            for (PyObject key : dict.asIterable()) {
                results.put(key.toString(), dict.__getitem__(key).toString());
            }
            return results;
        } finally {
            interpreter.cleanup();
        }
    }

    static Map<String, String> run() {
        return run(new PySystemState(), SCENARIOS, null);
    }

    /** The outcomes of {@link #SCENARIOS} when every operation is permitted. */
    static Map<String, String> expected() {
        String simple = "TypeAuthorizationScenarios$";
        Map<String, String> expected = new TreeMap<>();
        expected.put("attr.classReflection", "ok:True");
        expected.put("attr.constant", "ok:7");
        expected.put("attr.field", "ok:field");
        expected.put("attr.getattr", "ok:static");
        expected.put("attr.getattrDefault", "ok:field");
        expected.put("attr.missing",
                "AttributeError:type object '" + FIXTURE + "' has no attribute 'no_such_attribute'");
        expected.put("attr.nested", "ok:Class");
        expected.put("attr.overloadedInt", "ok:int");
        expected.put("attr.overloadedString", "ok:string");
        expected.put("attr.staticMethod", "ok:static");
        expected.put("attr.typeGetattribute", "ok:field");
        expected.put("attr.unboundInstanceMethod", "ok:instance");
        expected.put("bypass.dict", "ok:static");
        expected.put("bypass.dictField", "ok:field");
        expected.put("bypass.objectGetattribute", "ok:static");
        expected.put("ctor.args", "ok:5");
        expected.put("ctor.dunderCall", "ok:" + simple + "Fixture");
        expected.put("ctor.noArgs", "ok:" + simple + "Fixture");
        expected.put("ctor.pyObject", "ok:" + simple + "PyFixture");
        expected.put("ctor.subclass", "ok:Sub");
        expected.put("ctor.subclassInit", "ok:instance");
        expected.put("ctor.subclassSuper", "ok:4");
        expected.put("ctor.multiLevel", "ok:SubSub");
        expected.put("ctor.multiLevelImplicitInit", "ok:SubSubInit");
        expected.put("ctor.multiLevelExplicitInit", "ok:6");
        expected.put("ctor.multiLevelInheritedInit", "ok:4");
        expected.put("ctor.threeLevels", "ok:SubSubSub");
        expected.put("ctor.javaSubclassSubclass", "ok:ChildSub");
        expected.put("ctor.interfaceOnly", "ok:Task");
        expected.put("ctor.interfaceOnlyMultiLevel", "ok:SubTask");
        expected.put("del.newAttribute", "ok:deleted");
        expected.put("inherited.constructor", "ok:" + simple + "Child");
        expected.put("inherited.field", "ok:field");
        expected.put("inherited.staticMethod", "ok:static");
        expected.put("instance.field", "ok:3");
        expected.put("instance.method", "ok:instance");
        expected.put("instance.staticField", "ok:field");
        expected.put("instance.staticMethod", "ok:static");
        expected.put("instance.type", "ok:static");
        expected.put("meta.dict", "ok:True");
        expected.put("meta.isinstance", "ok:True");
        expected.put("meta.issubclass", "ok:True");
        expected.put("meta.module", "ok:org.python.core");
        expected.put("meta.mro", "ok:3");
        expected.put("meta.name", "ok:" + simple + "Fixture");
        expected.put("meta.repr", "ok:True");
        expected.put("resolved.classReflection", "ok:True");
        expected.put("resolved.fieldGet", "ok:field");
        expected.put("resolved.fieldGetInstance", "ok:field");
        expected.put("resolved.nested", "ok:nested");
        expected.put("resolved.overloaded", "ok:int");
        expected.put("resolved.staticMethod", "ok:static");
        expected.put("set.newAttribute", "ok:set");
        expected.put("set.staticField", "ok:set");
        expected.put("set.typeSetattr", "ok:NoneType");
        return expected;
    }
}
