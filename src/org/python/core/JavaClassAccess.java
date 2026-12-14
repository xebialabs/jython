package org.python.core;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.concurrent.atomic.AtomicReference;

import org.python.core.JavaClassAuthorizer.Operation;

/**
 * Holds the {@link JavaClassAuthorizer} of the process and enforces its decisions:.
 * <p>
 * Without an installed authorizer Jython behaves as usual. An authorizer can be installed once per process and can
 * then neither be replaced nor removed, so code running inside Jython cannot switch enforcement off. It applies to
 * every {@link PySystemState}, including ones created after installation.
 */
public final class JavaClassAccess {

    private static final AtomicReference<JavaClassAuthorizer> AUTHORIZER = new AtomicReference<>();

    private JavaClassAccess() {}

    /**
     * Installs the authorizer of the process. Installing the same instance again has no effect.
     *
     * @throws IllegalStateException if a different authorizer is already installed
     */
    public static void install(JavaClassAuthorizer authorizer) {
        if (authorizer == null) {
            throw new NullPointerException("authorizer");
        }
        if (!AUTHORIZER.compareAndSet(null, authorizer) && AUTHORIZER.get() != authorizer) {
            throw new IllegalStateException("A different Java class authorizer is already installed");
        }
    }

    /** Whether {@code authorizer} is the installed authorizer. */
    public static boolean isInstalled(JavaClassAuthorizer authorizer) {
        return authorizer != null && AUTHORIZER.get() == authorizer;
    }

    /**
     * Enforcement for an import that selected {@code entry} under {@code name} in {@code sys.modules}. Called by
     * {@link imp} with the import lock held, on the object the import goes on to use.
     *
     * @return {@code entry}
     * @throws PyException {@code ImportError} if the authorizer refuses the Java class backing {@code entry}
     */
    static PyObject authorizeImport(String name, PyObject entry) {
        JavaClassAuthorizer authorizer = AUTHORIZER.get();
        if (authorizer == null) {
            return entry;
        }
        Class<?> javaClass = javaClassOf(entry);
        if (javaClass != null) {
            String denial = authorizer.authorize(Operation.IMPORT, name, javaClass);
            if (denial != null) {
                throw Py.ImportError(denial);
            }
        }
        return entry;
    }

    /**
     * Enforcement for getting attribute {@code name} of the Java type object {@code type}. The attributes
     * Python's {@code type} defines for every type ({@code __name__}, {@code __module__}, {@code __dict__} and so on)
     * are type metadata, not an operation on the Java type, and are not authorized. Jython's own machinery reads them,
     * for example to format exceptions.
     *
     * @throws PyException wrapping a {@link SecurityException} if the authorizer refuses
     */
    static void authorizeTypeAttribute(PyType type, String name) {
        JavaClassAuthorizer authorizer = AUTHORIZER.get();
        if (authorizer != null && PyType.TYPE.lookup(name) == null) {
            enforce(authorizer, Operation.TYPE_ATTRIBUTE, name, javaTypeClass(type));
        }
    }

    /**
     * Enforcement for setting or deleting attribute {@code name} of the Java type object {@code type}. The
     * dictionary of a Java type is shared by every script, so every name is authorized.
     *
     * @throws PyException wrapping a {@link SecurityException} if the authorizer refuses
     */
    static void authorizeTypeModification(PyType type, String name) {
        JavaClassAuthorizer authorizer = AUTHORIZER.get();
        if (authorizer != null) {
            enforce(authorizer, Operation.TYPE_ATTRIBUTE, name, javaTypeClass(type));
        }
    }

    /**
     * Enforcement for the invocation of {@code method}, the overload Jython selected. Only static methods
     * are authorized; instance methods are not.
     *
     * @throws PyException wrapping a {@link SecurityException} if the authorizer refuses
     */
    static void authorizeInvocation(ReflectedArgs method) {
        JavaClassAuthorizer authorizer = AUTHORIZER.get();
        if (authorizer != null && method.isStatic) {
            enforce(authorizer, Operation.STATIC_METHOD, method.method.getName(), method.declaringClass);
        }
    }

    /**
     * Enforcement for reading or writing {@code field}. Only static fields are authorized; instance fields
     * are not.
     *
     * @throws PyException wrapping a {@link SecurityException} if the authorizer refuses
     */
    static void authorizeFieldAccess(Field field) {
        JavaClassAuthorizer authorizer = AUTHORIZER.get();
        if (authorizer != null && Modifier.isStatic(field.getModifiers())) {
            enforce(authorizer, Operation.STATIC_FIELD, field.getName(), field.getDeclaringClass());
        }
    }

    /**
     * Enforcement for invoking a constructor declared by {@code javaClass}. For a Jython proxy class, which
     * Jython generates for a Python subclass of Java types, the class whose constructor matters is the first Java
     * class in its superclass chain that is not itself a proxy: the proxy of a Python subclass of a Python subclass
     * extends the proxy of its Python base. A proxy chain that only implements interfaces ends at {@code Object} and
     * constructs no Java type. A Java class that is not a proxy is authorized as itself.
     *
     * @throws PyException wrapping a {@link SecurityException} if the authorizer refuses
     */
    static void authorizeConstruction(Class<?> javaClass) {
        JavaClassAuthorizer authorizer = AUTHORIZER.get();
        if (authorizer == null || javaClass == null) {
            return;
        }
        javaClass = firstJavaBase(javaClass);
        if (javaClass == null || javaClass == Object.class) {
            return;
        }
        enforce(authorizer, Operation.CONSTRUCTOR, "__init__", javaClass);
    }

    /**
     * {@code javaClass}, or for a proxy class the first superclass that is not a proxy. Proxies are identified as
     * Jython's construction machinery identifies them ({@link PyObject#proxyInit()},
     * {@link PyReflectedConstructor}): by {@link PyProxy}, which every generated proxy class implements.
     */
    private static Class<?> firstJavaBase(Class<?> javaClass) {
        while (javaClass != null && PyProxy.class.isAssignableFrom(javaClass)) {
            javaClass = javaClass.getSuperclass();
        }
        return javaClass;
    }

    private static void enforce(JavaClassAuthorizer authorizer, Operation operation, String name,
            Class<?> javaClass) {
        if (javaClass == null) {
            return;
        }
        String denial = authorizer.authorize(operation, name, javaClass);
        if (denial != null) {
            throw Py.JavaError(new SecurityException(denial));
        }
    }

    /**
     * The Java class of a Java type object, resolved as {@link PyType#__tojava__(Class)} resolves it without calling an
     * overridable method: the underlying class of a Java {@link PyObject} type, otherwise the proxied Java class.
     */
    private static Class<?> javaTypeClass(PyType type) {
        return type.underlying_class != null ? type.underlying_class : type.getProxyType();
    }

    /** The Java class a type object stands for, or {@code null} for anything that is not a type. */
    private static Class<?> javaClassOf(PyObject entry) {
        if (entry instanceof PyType) {
            Object javaClass = entry.__tojava__(Class.class);
            if (javaClass instanceof Class) {
                return (Class<?>) javaClass;
            }
        }
        return null;
    }
}
