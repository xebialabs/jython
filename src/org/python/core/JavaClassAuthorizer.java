package org.python.core;

/**
 * Callback through which an embedding application decides whether a script may use a Java class at a point where
 * Jython is about to hand the class to the script or to perform an operation on the class. Jython contains no access
 * policy of its own: it identifies the actual Java class and operation, calls the installed authorizer and enforces the
 * answer (see {@link JavaClassAccess}).
 * <p>
 * Implementations are called on the thread performing the operation, so they can evaluate the caller's current
 * execution context. They are called for every operation; Jython does not cache their decisions. They may be called
 * while Jython holds locks (such as the import lock) and must not run Python code or import modules. Member operations
 * are called very often, so a decision should be cheap.
 */
public interface JavaClassAuthorizer {

    /** The operation for which Jython asks for authorization. */
    enum Operation {
        /**
         * An import has selected a Java class entry from {@code sys.modules} (the name is the {@code sys.modules}
         * key). Called with the {@link PySystemState#getImportLock() import lock} of the importing system state
         * held, before the entry is returned to the import machinery.
         */
        IMPORT,

        /**
         * Getting, setting or deleting an attribute of a Java type object, such as a static method, a static field, a
         * nested type, or a {@code java.lang.Class} method reached through the type (the name is the attribute
         * name). Getting the attributes Python's {@code type} defines for every type (for example {@code __name__},
         * {@code __module__} or {@code __dict__}) is type metadata and is not asked for.
         */
        TYPE_ATTRIBUTE,

        /**
         * Invoking a static Java method, after Jython has selected the overload and before it invokes it (the name
         * is the method name; the class declares the method). Asked on every invocation, however the script obtained
         * the method.
         */
        STATIC_METHOD,

        /**
         * Reading or writing a static Java field (the name is the field name; the class declares the field). Asked on
         * every access, however the script obtained the field.
         */
        STATIC_FIELD,

        /**
         * Invoking a Java constructor, including the implicit construction of the Java superclass of a Python
         * subclass (the name is {@code __init__}; the class is the one whose constructor runs, or the Java superclass
         * of the Python subclass). Asked before every construction, however the script obtained the type.
         */
        CONSTRUCTOR
    }

    /**
     * Decides whether the current caller may perform {@code operation} on {@code javaClass}.
     *
     * @param operation the operation Jython is about to perform
     * @param name for {@link Operation#IMPORT}, the {@code sys.modules} key Jython selected; for the other
     *            operations, the attribute or member name
     * @param javaClass the Java class
     * @return {@code null} to permit the operation, or a message explaining why it is refused
     */
    String authorize(Operation operation, String name, Class<?> javaClass);
}
