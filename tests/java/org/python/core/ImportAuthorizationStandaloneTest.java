package org.python.core;

import java.util.Map;

import junit.framework.TestCase;

/**
 * Jython's import behaviour when no {@link JavaClassAuthorizer} is installed.
 */
public class ImportAuthorizationStandaloneTest extends TestCase {

    public void testNothingIsInstalledByDefault() {
        assertFalse(JavaClassAccess.isInstalled(null));
        assertFalse(JavaClassAccess.isInstalled(new JavaClassAuthorizer() {
            @Override
            public String authorize(Operation operation, String name, Class<?> javaClass) {
                return null;
            }
        }));
    }

    public void testImportScenariosBehaveAsTheOriginalImporter() {
        Map<String, String> actual = ImportAuthorizationScenarios.run();
        assertEquals(ImportAuthorizationScenarios.expected(), actual);
    }
}
