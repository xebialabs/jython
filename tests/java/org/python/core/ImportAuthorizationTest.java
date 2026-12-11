package org.python.core;

import static org.python.core.ImportAuthorizationScenarios.lines;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

import org.python.util.PythonInterpreter;

import junit.framework.TestCase;

/**
 * Import authorization through an installed {@link JavaClassAuthorizer}. The authorizer is installed once for the
 * whole class, as an embedding application would.
 */
public class ImportAuthorizationTest extends TestCase {

    /**
     * Records every import call; refuses the classes in {@link #denied}. Holds no policy beyond that set.
     */
    static final class RecordingAuthorizer implements JavaClassAuthorizer {

        final List<String> calls = Collections.synchronizedList(new ArrayList<String>());
        volatile Set<Class<?>> denied = Collections.emptySet();
        volatile RuntimeException failure;
        volatile Thread blockedThread;
        volatile CountDownLatch entered;
        volatile CountDownLatch release;

        @Override
        public String authorize(Operation operation, String name, Class<?> javaClass) {
            if (operation != Operation.IMPORT) {
                return null;
            }
            ReentrantLock lock = Py.getSystemState().getImportLock();
            calls.add(operation + " " + name + " " + javaClass.getName() + " held="
                    + lock.isHeldByCurrentThread());
            if (Thread.currentThread() == blockedThread) {
                entered.countDown();
                try {
                    release.await(30, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            if (failure != null) {
                throw failure;
            }
            return denied.contains(javaClass) ? "denied " + javaClass.getName() + " as " + name : null;
        }

        void reset() {
            calls.clear();
            denied = Collections.emptySet();
            failure = null;
            blockedThread = null;
        }

        void deny(Class<?>... classes) {
            Set<Class<?>> set = new HashSet<>();
            Collections.addAll(set, classes);
            denied = set;
        }

        Set<String> names() {
            Set<String> names = new TreeSet<>();
            synchronized (calls) {
                for (String call : calls) {
                    names.add(call.split(" ")[1]);
                }
            }
            return names;
        }
    }

    static final RecordingAuthorizer AUTHORIZER = new RecordingAuthorizer();

    static {
        JavaClassAccess.install(AUTHORIZER);
    }

    @Override
    protected void setUp() {
        AUTHORIZER.reset();
    }

    private static Map<String, String> run(String script, Runnable afterPrelude) {
        return ImportAuthorizationScenarios.run(new PySystemState(), script, afterPrelude);
    }

    private static Runnable deny(final Class<?>... classes) {
        return new Runnable() {
            @Override
            public void run() {
                AUTHORIZER.calls.clear();
                AUTHORIZER.deny(classes);
            }
        };
    }

    public void testPermittedImportsBehaveAsTheOriginalImporter() {
        assertEquals(ImportAuthorizationScenarios.expected(), ImportAuthorizationScenarios.run());
        assertTrue(AUTHORIZER.calls.contains("IMPORT java.lang.Thread java.lang.Thread held=true"));
        // Only Java type entries reach the authorizer (Java classes and Jython's built-in modules, which are Java
        // types too), never Python modules or Java packages, and always with the import lock held.
        for (String name : new String[] {"os", "posixpath", "relpkg.child", "relpkg.java.lang.Thread", "java",
                "java.lang", "java.util", "java.util.concurrent"}) {
            assertFalse(name, AUTHORIZER.names().contains(name));
        }
        synchronized (AUTHORIZER.calls) {
            for (String call : AUTHORIZER.calls) {
                assertTrue(call, call.startsWith("IMPORT ") && call.endsWith(" held=true"));
            }
        }
    }

    public void testCachedDeniedClassIsRefusedForEveryImportForm() {
        Map<String, String> results = run(lines(
                "outcome('import', lambda: exec_('import java.lang.Thread'))",
                "outcome('importAs', lambda: exec_('import java.lang.Thread as T'))",
                "outcome('fromClass', lambda: exec_('from java.lang.Thread import currentThread'))",
                "outcome('top', lambda: __import__('java.lang.Thread'))",
                "outcome('fromlist', lambda: __import__('java.lang.Thread', None, None, ['currentThread'], 0))",
                "outcome('unicode', lambda: __import__(u'java.lang.Thread', None, None, [u'currentThread']))",
                "outcome('keywords', lambda: __import__(name='java.lang.Thread', fromlist=['currentThread'], level=-1))",
                "outcome('python', lambda: __import__('os.path', None, None, ['sep']))"),
                deny(Thread.class));
        String denial = "ImportError:denied java.lang.Thread as java.lang.Thread";
        for (String form : new String[] {"import", "importAs", "fromClass", "top", "fromlist", "unicode",
                "keywords"}) {
            assertEquals(form, denial, results.get(form));
        }
        assertEquals("ok:posixpath", results.get("python"));
    }

    public void testUncachedDeniedClassIsRefusedBeforeItIsPublished() {
        Map<String, String> results = run(lines(
                "outcome('import', lambda: exec_('import java.lang.Runtime'))",
                "results['cached'] = str('java.lang.Runtime' in sys.modules)"),
                deny(Runtime.class));
        assertEquals("ImportError:denied java.lang.Runtime as java.lang.Runtime", results.get("import"));
        assertEquals("False", results.get("cached"));
    }

    public void testRelativeFirstSelectionDoesNotAuthorizeTheUnusedAbsoluteName() {
        Map<String, String> results = run(ImportAuthorizationScenarios.SCENARIOS, deny(Thread.class));
        Map<String, String> expected = ImportAuthorizationScenarios.expected();
        for (String relative : new String[] {"relative.implicit", "relative.explicit",
                "relative.collisionImplicit", "relative.collisionExplicit", "relative.collisionTop",
                "fromlist.relative", "statement.relative", "absolute.noFallbackForExplicit"}) {
            assertEquals(relative, expected.get(relative), results.get(relative));
        }
        // When the relative attempt misses and Jython selects the absolute name, the selected entry is refused and
        // the refusal is not mistaken for a missing module.
        String denial = "ImportError:denied java.lang.Thread as java.lang.Thread";
        assertEquals(denial, results.get("absolute.collision"));
        assertEquals(denial, results.get("absolute.fallback"));
        // Refused before the from-list is used: __len__ was called by __import__, nothing iterated it.
        assertEquals(denial, results.get("fromlist.javaClass"));
        assertEquals("len=1 iter=0", results.get("fromlist.javaClass.calls"));
    }

    public void testRelativeCollisionDoesNotConsultTheAuthorizer() {
        run(lines(
                "__import__('java.lang.Thread', IN_RELPKG, None, ['marker'], -1)",
                "__import__('java.lang.Thread', IN_RELPKG, None, ['marker'], 1)"),
                deny(Thread.class));
        assertEquals(Collections.<String> emptySet(), AUTHORIZER.names());
    }

    public void testAuthorizerReceivesTheSelectedKeyAndClassOfAliases() {
        Map<String, String> results = run(lines(
                "sys.modules['thread_alias'] = sys.modules['java.lang.Thread']",
                "outcome('alias', lambda: __import__('thread_alias'))"),
                deny());
        assertEquals("ok:Thread", results.get("alias"));
        assertEquals(Collections.singletonList("IMPORT thread_alias java.lang.Thread held=true"), AUTHORIZER.calls);
    }

    public void testAuthorizedEntryIsTheReturnedEntry() {
        Map<String, String> results = run(lines(
                "import java.lang.Thread as T",
                "results['same'] = str(T is sys.modules['java.lang.Thread'])"),
                deny());
        assertEquals("True", results.get("same"));
        assertEquals(Collections.singletonList("IMPORT java.lang.Thread java.lang.Thread held=true"),
                AUTHORIZER.calls);
    }

    public void testDecisionsAreNotCached() {
        final PySystemState sys = new PySystemState();
        PythonInterpreter interpreter = new PythonInterpreter(null, sys);
        try {
            interpreter.exec("import java.lang.Thread");
            AUTHORIZER.deny(Thread.class);
            assertImportError("denied java.lang.Thread as java.lang.Thread", interpreter, "import java.lang.Thread");
            AUTHORIZER.deny();
            interpreter.exec("import java.lang.Thread");
            AUTHORIZER.deny(Thread.class);
            assertImportError("denied java.lang.Thread as java.lang.Thread", interpreter, "import java.lang.Thread");
            assertEquals(4, Collections.frequency(AUTHORIZER.calls,
                    "IMPORT java.lang.Thread java.lang.Thread held=true"));
        } finally {
            interpreter.cleanup();
        }
    }

    public void testImportLockIsReleasedAfterDenialAndAfterAuthorizerFailure() {
        PySystemState sys = new PySystemState();
        PythonInterpreter interpreter = new PythonInterpreter(null, sys);
        try {
            interpreter.exec("import java.lang.Thread");
            ReentrantLock lock = sys.getImportLock();

            AUTHORIZER.deny(Thread.class);
            assertImportError("denied java.lang.Thread as java.lang.Thread", interpreter, "import java.lang.Thread");
            assertFalse(lock.isLocked());

            AUTHORIZER.deny();
            AUTHORIZER.failure = new IllegalStateException("authorizer failed");
            try {
                interpreter.exec("import java.lang.Thread");
                fail("an authorizer failure must not permit the import");
            } catch (RuntimeException e) {
                assertTrue(String.valueOf(e), causedBy(e, AUTHORIZER.failure));
            }
            assertFalse(lock.isLocked());
            for (String call : AUTHORIZER.calls) {
                assertTrue(call, call.endsWith("held=true"));
            }
        } finally {
            AUTHORIZER.failure = null;
            interpreter.cleanup();
        }
    }

    /**
     * While one thread is being authorized, another import on the same system state waits for the import lock, and an
     * import on a different system state does not: the lock is the per-state import lock, not a global one.
     */
    public void testAuthorizationHoldsThePerStateImportLock() throws Exception {
        final PySystemState shared = new PySystemState();
        final PySystemState other = new PySystemState();
        new PythonInterpreter(null, shared).exec("import java.lang.Thread");
        new PythonInterpreter(null, other).exec("import java.lang.Thread");

        final AtomicReference<String> sameState = new AtomicReference<>();
        final AtomicReference<String> otherState = new AtomicReference<>();
        AUTHORIZER.entered = new CountDownLatch(1);
        AUTHORIZER.release = new CountDownLatch(1);
        Thread authorizing = new Thread(new Runnable() {
            @Override
            public void run() {
                new PythonInterpreter(null, shared).exec("import java.lang.Thread");
            }
        });
        AUTHORIZER.blockedThread = authorizing;
        authorizing.start();
        assertTrue(AUTHORIZER.entered.await(30, TimeUnit.SECONDS));

        Thread waiting = importer(shared, "import os.path\nresult = os.path.__name__", sameState);
        waiting.start();
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (!shared.getImportLock().hasQueuedThread(waiting) && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertTrue("the second import must wait for the import lock", shared.getImportLock().hasQueuedThread(waiting));
        assertNull(sameState.get());

        Thread independent = importer(other, "import java.lang.Thread as T\nresult = T.__name__", otherState);
        independent.start();
        independent.join(TimeUnit.SECONDS.toMillis(30));
        assertEquals("Thread", otherState.get());
        assertNull(sameState.get());

        AUTHORIZER.release.countDown();
        authorizing.join(TimeUnit.SECONDS.toMillis(30));
        waiting.join(TimeUnit.SECONDS.toMillis(30));
        assertEquals("posixpath", sameState.get());
        assertFalse(shared.getImportLock().isLocked());
    }

    public void testAuthorizerCanBeInstalledOnlyOnce() {
        JavaClassAccess.install(AUTHORIZER);
        RecordingAuthorizer other = new RecordingAuthorizer();
        try {
            JavaClassAccess.install(other);
            fail("a second authorizer must not replace the installed one");
        } catch (IllegalStateException expected) {
            // expected
        }
        assertTrue(JavaClassAccess.isInstalled(AUTHORIZER));
        assertFalse(JavaClassAccess.isInstalled(other));
    }

    public void testScriptsCannotReplaceTheInstalledAuthorizer() {
        Map<String, String> results = run(lines(
                "from org.python.core import JavaClassAccess, JavaClassAuthorizer",
                "class PermitAll(JavaClassAuthorizer):",
                "    def authorize(self, operation, name, javaClass):",
                "        return None",
                "outcome('install', lambda: JavaClassAccess.install(PermitAll()))",
                "outcome('import', lambda: exec_('import java.lang.Thread'))"),
                deny(Thread.class));
        assertTrue(results.get("install"), results.get("install").contains("already installed"));
        assertEquals("ImportError:denied java.lang.Thread as java.lang.Thread", results.get("import"));
        assertTrue(JavaClassAccess.isInstalled(AUTHORIZER));
    }

    private static Thread importer(final PySystemState sys, final String script,
            final AtomicReference<String> result) {
        return new Thread(new Runnable() {
            @Override
            public void run() {
                PythonInterpreter interpreter = new PythonInterpreter(null, sys);
                interpreter.exec(script);
                result.set(interpreter.get("result").toString());
            }
        });
    }

    private static void assertImportError(String message, PythonInterpreter interpreter, String script) {
        try {
            interpreter.exec(script);
            fail("expected ImportError: " + message);
        } catch (PyException e) {
            assertTrue(String.valueOf(e), e.match(Py.ImportError));
            assertEquals(message, e.value.__str__().toString());
        }
    }

    private static boolean causedBy(Throwable error, Throwable cause) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (t == cause) {
                return true;
            }
        }
        return false;
    }
}
