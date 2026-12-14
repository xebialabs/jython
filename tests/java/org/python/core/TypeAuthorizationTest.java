package org.python.core;

import static org.python.core.ImportAuthorizationScenarios.lines;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import org.python.core.TypeAuthorizationScenarios.Child;
import org.python.core.TypeAuthorizationScenarios.Fixture;
import org.python.core.TypeAuthorizationScenarios.PyFixture;
import org.python.util.PythonInterpreter;

import junit.framework.TestCase;

/**
 * Java type operation authorization through an installed {@link JavaClassAuthorizer}. The authorizer is installed once
 * for the whole class, as an embedding application would.
 */
public class TypeAuthorizationTest extends TestCase {

    /** Records every call; refuses the classes denied for the calling thread. Holds no policy beyond that set. */
    static final class RecordingAuthorizer implements JavaClassAuthorizer {

        final List<String> calls = Collections.synchronizedList(new ArrayList<String>());
        volatile Set<Class<?>> denied = Collections.emptySet();
        /** The operations refused for {@link #denied} classes; {@code null} refuses every operation. */
        volatile Set<Operation> deniedOperations;
        final ThreadLocal<Set<Class<?>>> deniedOnThread = new ThreadLocal<>();

        @Override
        public String authorize(Operation operation, String name, Class<?> javaClass) {
            calls.add(operation.name() + " " + name + " " + javaClass.getName());
            Set<Class<?>> set = deniedOnThread.get() != null ? deniedOnThread.get() : denied;
            Set<Operation> operations = deniedOperations;
            boolean refused = set.contains(javaClass) && (operations == null || operations.contains(operation));
            return refused ? "denied " + javaClass.getName() : null;
        }

        void reset() {
            calls.clear();
            denied = Collections.emptySet();
            deniedOperations = null;
            deniedOnThread.remove();
        }

        /** The classes of the recorded calls for {@code operation}, in call order. */
        List<String> targets(Operation operation) {
            List<String> targets = new ArrayList<>();
            synchronized (calls) {
                for (String call : calls) {
                    String[] parts = call.split(" ");
                    if (parts[0].equals(operation.name())) {
                        targets.add(parts[2]);
                    }
                }
            }
            return targets;
        }

        Set<String> operations() {
            Set<String> operations = new TreeSet<>();
            synchronized (calls) {
                for (String call : calls) {
                    operations.add(call.split(" ")[0]);
                }
            }
            return operations;
        }
    }

    static final RecordingAuthorizer AUTHORIZER = new RecordingAuthorizer();

    static {
        JavaClassAccess.install(AUTHORIZER);
    }

    static final String DENIED = "SecurityException:denied " + Fixture.class.getName();

    @Override
    protected void setUp() {
        AUTHORIZER.reset();
    }

    private static Set<Class<?>> set(Class<?>... classes) {
        Set<Class<?>> set = new HashSet<>();
        Collections.addAll(set, classes);
        return set;
    }

    private static Runnable deny(final Class<?>... classes) {
        return new Runnable() {
            @Override
            public void run() {
                AUTHORIZER.calls.clear();
                AUTHORIZER.denied = set(classes);
            }
        };
    }

    private static Map<String, String> runDenying(Class<?>... classes) {
        return TypeAuthorizationScenarios.run(new PySystemState(), TypeAuthorizationScenarios.SCENARIOS,
                deny(classes));
    }

    public void testPermittedOperationsBehaveAsWithoutAuthorizer() {
        assertEquals(TypeAuthorizationScenarios.expected(), TypeAuthorizationScenarios.run());
        Set<String> operations = AUTHORIZER.operations();
        for (String operation : new String[] {"TYPE_ATTRIBUTE", "STATIC_METHOD", "STATIC_FIELD", "CONSTRUCTOR"}) {
            assertTrue(operation + " in " + operations, operations.contains(operation));
        }
    }

    public void testEveryProtectedOperationOnADeniedTypeIsRefused() {
        Map<String, String> results = runDenying(Fixture.class);
        Map<String, String> expected = new TreeMap<>(TypeAuthorizationScenarios.expected());
        for (String key : new String[] {
                // static attribute lookup, including reflection through the type and absent names
                "attr.staticMethod", "attr.overloadedInt", "attr.overloadedString", "attr.field", "attr.constant",
                "attr.nested", "attr.unboundInstanceMethod", "attr.getattr", "attr.getattrDefault",
                "attr.typeGetattribute", "attr.classReflection", "attr.missing",
                // constructors, also of Python subclasses and Java PyObject types
                "ctor.noArgs", "ctor.args", "ctor.dunderCall", "ctor.subclass", "ctor.subclassInit",
                "ctor.subclassSuper",
                // Python subclasses at any depth construct their first Java base, implicitly or explicitly
                "ctor.multiLevel", "ctor.multiLevelImplicitInit", "ctor.multiLevelExplicitInit",
                "ctor.multiLevelInheritedInit", "ctor.threeLevels",
                // inherited static members are authorized against their declaring class
                "inherited.staticMethod", "inherited.field",
                // previously resolved members are authorized at use
                "resolved.staticMethod", "resolved.overloaded", "resolved.fieldGet", "resolved.fieldGetInstance",
                // lookups that bypass type attribute lookup are authorized at use
                "bypass.objectGetattribute", "bypass.dict", "bypass.dictField",
                // static members through instances
                "instance.staticMethod", "instance.staticField", "instance.type",
                // modification of the type
                "set.staticField", "set.newAttribute", "set.typeSetattr"}) {
            expected.put(key, DENIED);
        }
        // Deleting the attribute the refused setattr did not add.
        expected.put("del.newAttribute", DENIED);
        assertEquals(expected, results);
    }

    public void testOutOfScopeOperationsOnADeniedTypeAreNotRefused() {
        Map<String, String> results = runDenying(Fixture.class);
        Map<String, String> permitted = TypeAuthorizationScenarios.expected();
        for (String key : new String[] {
                // Python type metadata
                "meta.name", "meta.module", "meta.repr", "meta.isinstance", "meta.issubclass", "meta.mro", "meta.dict",
                // a nested type is authorized against its own class; a Java subclass against its own class
                "resolved.nested", "inherited.constructor", "ctor.javaSubclassSubclass",
                // proxies that only implement interfaces construct no Java type
                "ctor.interfaceOnly", "ctor.interfaceOnlyMultiLevel",
                // reflection through a previously resolved java.lang.Class method, and instance members
                "resolved.classReflection", "instance.method", "instance.field"}) {
            assertEquals(key, permitted.get(key), results.get(key));
        }
    }

    public void testNestedTypesAreAuthorizedAgainstTheirOwnClass() {
        Map<String, String> results = runDenying(Fixture.Nested.class);
        assertEquals("SecurityException:denied " + Fixture.Nested.class.getName(), results.get("resolved.nested"));
        assertEquals("ok:static", results.get("attr.staticMethod"));
        assertEquals("ok:Class", results.get("attr.nested"));
    }

    public void testJavaPyObjectTypesAndSubclassesAreAuthorizedAgainstTheirOwnClass() {
        Map<String, String> results = runDenying(PyFixture.class, Child.class);
        assertEquals("SecurityException:denied " + PyFixture.class.getName(), results.get("ctor.pyObject"));
        assertEquals("SecurityException:denied " + Child.class.getName(), results.get("inherited.constructor"));
        assertEquals("SecurityException:denied " + Child.class.getName(), results.get("ctor.javaSubclassSubclass"));
        assertEquals("ok:SubSub", results.get("ctor.multiLevel"));
        // The inherited static members are declared by Fixture, which is permitted.
        assertEquals("SecurityException:denied " + Child.class.getName(), results.get("inherited.staticMethod"));
        assertEquals("ok:static", results.get("attr.staticMethod"));
    }

    public void testRequestsIdentifyTheOperationMemberAndClass() {
        TypeAuthorizationScenarios.run(new PySystemState(), lines(
                "Fixture.staticMethod",
                "resolved_static()",
                "Holder.name",
                "Fixture(1)",
                "Child.staticMethod()"), deny());
        List<String> calls = new ArrayList<>(AUTHORIZER.calls);
        String fixture = Fixture.class.getName();
        String child = Child.class.getName();
        assertEquals(lines(
                "TYPE_ATTRIBUTE staticMethod " + fixture,
                "STATIC_METHOD staticMethod " + fixture,
                "STATIC_FIELD NAME " + fixture,
                "CONSTRUCTOR __init__ " + fixture,
                "TYPE_ATTRIBUTE staticMethod " + child,
                "STATIC_METHOD staticMethod " + fixture), lines(calls.toArray(new String[0])));
    }

    /**
     * The construction of a Python subclass is authorized against the first Java class that is not a Jython proxy,
     * however many Python classes (each with its own proxy) lie in between, and whichever path initializes the proxy.
     */
    public void testConstructionIsAuthorizedAgainstTheFirstJavaBaseOfAProxyChain() {
        Map<String, List<String>> targets = constructionTargets("SubSub()", "SubSubSub()", "SubSubInit()",
                "SubSubExplicit()", "SubSubSuper()", "ChildSub()", "Task()", "SubTask()");
        String fixture = Fixture.class.getName();
        String child = Child.class.getName();
        for (String expression : new String[] {"SubSub()", "SubSubSub()", "SubSubInit()", "SubSubExplicit()",
                "SubSubSuper()"}) {
            List<String> classes = targets.get(expression);
            assertFalse(expression, classes.isEmpty());
            assertEquals(expression + " " + classes, Collections.singleton(fixture), new HashSet<>(classes));
        }
        assertEquals(Collections.singletonList(child), targets.get("ChildSub()"));
        assertEquals(Collections.emptyList(), targets.get("Task()"));
        assertEquals(Collections.emptyList(), targets.get("SubTask()"));
    }

    private static Map<String, List<String>> constructionTargets(String... expressions) {
        Map<String, List<String>> targets = new TreeMap<>();
        PythonInterpreter interpreter = new PythonInterpreter(null, new PySystemState());
        try {
            interpreter.exec(TypeAuthorizationScenarios.PRELUDE);
            for (String expression : expressions) {
                AUTHORIZER.calls.clear();
                interpreter.eval(expression);
                targets.put(expression, AUTHORIZER.targets(JavaClassAuthorizer.Operation.CONSTRUCTOR));
            }
        } finally {
            interpreter.cleanup();
        }
        return targets;
    }

    /** A refusal of CONSTRUCTOR alone refuses construction; imports and type attributes of the class stay permitted. */
    public void testConstructionIsRefusedByTheConstructorOperationAlone() {
        AUTHORIZER.deniedOperations = Collections.singleton(JavaClassAuthorizer.Operation.CONSTRUCTOR);
        Map<String, String> results = runDenying(Fixture.class);
        for (String key : new String[] {"ctor.noArgs", "ctor.subclass", "ctor.subclassInit", "ctor.subclassSuper",
                "ctor.multiLevel", "ctor.multiLevelImplicitInit", "ctor.multiLevelExplicitInit",
                "ctor.multiLevelInheritedInit", "ctor.threeLevels"}) {
            assertEquals(key, DENIED, results.get(key));
        }
        Map<String, String> permitted = TypeAuthorizationScenarios.expected();
        for (String key : new String[] {"attr.staticMethod", "attr.field", "resolved.staticMethod",
                "ctor.javaSubclassSubclass", "ctor.interfaceOnly", "ctor.interfaceOnlyMultiLevel"}) {
            assertEquals(key, permitted.get(key), results.get(key));
        }
    }

    public void testTypeMetadataDoesNotReachTheAuthorizer() {
        TypeAuthorizationScenarios.run(new PySystemState(), lines(
                "Fixture.__name__, Fixture.__module__, Fixture.__dict__, Fixture.__mro__, repr(Fixture)",
                "isinstance(instance, Fixture), issubclass(Child, Fixture)"), deny(Fixture.class));
        assertEquals(Collections.emptyList(), new ArrayList<>(AUTHORIZER.calls));
    }

    /** Built for the first time by {@link #testBuildingAJavaTypeDoesNotReachTheAuthorizer}. */
    public static class Unbuilt implements Comparable<Unbuilt>, Cloneable, java.io.Serializable {
        public static int count;

        @Override
        public int compareTo(Unbuilt other) {
            return 0;
        }
    }

    /** Jython adds methods to a Java type while building it; that is not a modification of the type by a script. */
    public void testBuildingAJavaTypeDoesNotReachTheAuthorizer() {
        AUTHORIZER.denied = set(Unbuilt.class);
        PyType type = PyType.fromClass(Unbuilt.class);
        assertEquals(Collections.emptyList(), new ArrayList<>(AUTHORIZER.calls));
        assertNotNull(type.lookup("__copy__"));
        assertNotNull(type.lookup("__lt__"));
    }

    public void testDecisionsAreNotCachedAcrossCalls() {
        final PythonInterpreter interpreter = new PythonInterpreter(null, new PySystemState());
        try {
            interpreter.exec(TypeAuthorizationScenarios.PRELUDE);
            for (int round = 0; round < 3; round++) {
                AUTHORIZER.denied = set();
                assertEquals("static", interpreter.eval("resolved_static()").toString());
                assertEquals("field", interpreter.eval("Fixture.NAME").toString());
                AUTHORIZER.denied = set(Fixture.class);
                for (String expression : new String[] {"resolved_static()", "Fixture.NAME", "Fixture()",
                        "Holder.name"}) {
                    try {
                        interpreter.eval(expression);
                        fail(expression + " permitted in round " + round);
                    } catch (PyException e) {
                        assertTrue(expression, e.match(PyType.fromClass(SecurityException.class)));
                    }
                }
            }
        } finally {
            interpreter.cleanup();
        }
    }

    /** Each thread is authorized in its own context while it shares the interpreter, types and resolved members. */
    public void testConcurrentCallersAreAuthorizedOnTheirOwnThread() throws Exception {
        final PythonInterpreter interpreter = new PythonInterpreter(null, new PySystemState());
        interpreter.exec(TypeAuthorizationScenarios.PRELUDE);
        final PyObject code = interpreter.compile(
                "r = (resolved_static(), Fixture.NAME, Fixture(2).value, Fixture.staticMethod())");
        final int threads = 8;
        final int iterations = 500;
        final CyclicBarrier start = new CyclicBarrier(threads);
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<int[]>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                final boolean restricted = t % 2 == 0;
                futures.add(pool.submit(new Callable<int[]>() {
                    @Override
                    public int[] call() throws Exception {
                        AUTHORIZER.deniedOnThread.set(restricted ? set(Fixture.class) : set());
                        Py.setSystemState(interpreter.getSystemState());
                        PyObject locals = new PyStringMap();
                        start.await(30, TimeUnit.SECONDS);
                        int permitted = 0;
                        int refused = 0;
                        for (int i = 0; i < iterations; i++) {
                            try {
                                Py.runCode((PyCode) code, locals, interpreter.getLocals());
                                permitted++;
                            } catch (PyException e) {
                                if (!e.match(PyType.fromClass(SecurityException.class))) {
                                    throw e;
                                }
                                refused++;
                            }
                        }
                        AUTHORIZER.deniedOnThread.remove();
                        return new int[] {permitted, refused};
                    }
                }));
            }
            for (int t = 0; t < threads; t++) {
                int[] counts = futures.get(t).get(60, TimeUnit.SECONDS);
                if (t % 2 == 0) {
                    assertEquals("restricted thread " + t, 0, counts[0]);
                    assertEquals("restricted thread " + t, iterations, counts[1]);
                } else {
                    assertEquals("trusted thread " + t, iterations, counts[0]);
                    assertEquals("trusted thread " + t, 0, counts[1]);
                }
            }
        } finally {
            pool.shutdownNow();
            interpreter.cleanup();
        }
    }

    public void testARefusalIsNotAnAttributeError() {
        Map<String, String> results = TypeAuthorizationScenarios.run(new PySystemState(), lines(
                "outcome('hasattr', lambda: hasattr(Fixture, 'NAME'))",
                "outcome('exceptAttributeError', lambda: (lambda: Fixture.NAME)())"), deny(Fixture.class));
        // hasattr() swallows every exception, so a refused attribute looks absent: the operation is still not
        // performed. getattr() with a default only swallows AttributeError and so reports the refusal.
        assertEquals("ok:False", results.get("hasattr"));
        assertEquals(DENIED, results.get("exceptAttributeError"));
    }

    public void testTheInstalledAuthorizerCannotBeReplaced() {
        try {
            JavaClassAccess.install(new RecordingAuthorizer());
            fail("replaced the authorizer");
        } catch (IllegalStateException expected) {
            assertTrue(JavaClassAccess.isInstalled(AUTHORIZER));
        }
    }
}
