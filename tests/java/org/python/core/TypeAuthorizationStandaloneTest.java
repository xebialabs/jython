package org.python.core;

import junit.framework.TestCase;

/**
 * Jython's Java type operations when no {@link JavaClassAuthorizer} is installed.
 */
public class TypeAuthorizationStandaloneTest extends TestCase {

    public void testTypeOperationsBehaveAsTheOriginalJython() {
        assertFalse(JavaClassAccess.isInstalled(null));
        assertEquals(TypeAuthorizationScenarios.expected(), TypeAuthorizationScenarios.run());
    }
}
