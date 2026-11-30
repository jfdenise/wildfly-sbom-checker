/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.wildfly.sbom.structure;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.BomReference;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Metadata;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SbomStructureCheckerTest {

    private static final String PRODUCT_CPE = "cpe:/a:redhat:jboss_enterprise_application_platform:8.2";
    private static final String XP_CPE = "cpe:/a:redhat:jboss_enterprise_application_platform_xp:7.0";

    private Bom bom;
    private Component product;
    private Dependency productDeps;

    @BeforeEach
    void setUp() {
        bom = new Bom();
        bom.setComponents(new ArrayList<>());
        bom.setDependencies(new ArrayList<>());
        product = component(Component.Type.APPLICATION, "pkg:generic/jboss-eap@8.2", "JBoss EAP");
        product.setCpe(PRODUCT_CPE);
        Metadata metadata = new Metadata();
        metadata.setComponent(product);
        bom.setMetadata(metadata);
        productDeps = new Dependency(product.getBomRef());
        bom.getDependencies().add(productDeps);
    }

    private static Component component(Component.Type type, String purl, String name) {
        Component c = new Component();
        c.setType(type);
        c.setBomRef(purl);
        c.setPurl(purl);
        c.setName(name);
        return c;
    }

    private Component library(String name) {
        Component c = component(Component.Type.LIBRARY, "pkg:maven/org.foo/" + name + "@1.0", name);
        bom.getComponents().add(c);
        return c;
    }

    private Component framework(String name, String cpe) {
        Component fw = component(Component.Type.FRAMEWORK, "pkg:generic/" + name + "@1.0", name);
        fw.setCpe(cpe);
        bom.getComponents().add(fw);
        productDeps.addDependency(new Dependency(fw.getBomRef()));
        bom.getDependencies().add(new Dependency(fw.getBomRef()));
        return fw;
    }

    private void direct(Component c) {
        productDeps.addDependency(new Dependency(c.getBomRef()));
    }

    private void provide(Component fw, Component c) {
        for (Dependency d : bom.getDependencies()) {
            if (d.getRef().equals(fw.getBomRef())) {
                d.addProvides(new BomReference(c.getBomRef()));
            }
        }
    }

    // ---- placement --------------------------------------------------------

    @Test
    void placement_directAndProvided_ok() {
        direct(library("a"));
        Component fw = framework("eap-xp", XP_CPE);
        provide(fw, library("b"));
        assertTrue(SbomStructureChecker.checkPlacement(bom).isEmpty());
    }

    @Test
    void placement_componentNowhere() {
        library("a");
        List<String> issues = SbomStructureChecker.checkPlacement(bom);
        assertEquals(1, issues.size());
        assertTrue(issues.get(0).contains("neither a direct dependency"));
    }

    @Test
    void placement_directAndProvided() {
        Component a = library("a");
        direct(a);
        provide(framework("eap-xp", XP_CPE), a);
        List<String> issues = SbomStructureChecker.checkPlacement(bom);
        assertEquals(1, issues.size());
        assertTrue(issues.get(0).contains("direct dependency of the product and provided by"));
    }

    @Test
    void placement_providedByTwoFrameworks() {
        Component a = library("a");
        provide(framework("eap-xp", XP_CPE), a);
        provide(framework("other", XP_CPE), a);
        List<String> issues = SbomStructureChecker.checkPlacement(bom);
        assertEquals(1, issues.size());
        assertTrue(issues.get(0).contains("several frameworks"));
    }

    @Test
    void placement_frameworkNotDirectDependency() {
        Component fw = component(Component.Type.FRAMEWORK, "pkg:generic/eap-xp@1.0", "eap-xp");
        fw.setCpe(XP_CPE);
        bom.getComponents().add(fw);
        List<String> issues = SbomStructureChecker.checkPlacement(bom);
        assertEquals(1, issues.size());
        assertTrue(issues.get(0).contains("not a direct dependency"));
    }

    @Test
    void placement_noProduct() {
        bom.setMetadata(null);
        assertEquals(1, SbomStructureChecker.checkPlacement(bom).size());
    }

    // ---- graph ------------------------------------------------------------

    @Test
    void graph_unknownRefs() {
        Component fw = framework("eap-xp", XP_CPE);
        productDeps.addDependency(new Dependency("pkg:maven/org.foo/ghost@1.0"));
        for (Dependency d : bom.getDependencies()) {
            if (d.getRef().equals(fw.getBomRef())) {
                d.addProvides(new BomReference("pkg:maven/org.foo/ghost2@1.0"));
            }
        }
        bom.getDependencies().add(new Dependency("pkg:maven/org.foo/ghost3@1.0"));
        assertEquals(3, SbomStructureChecker.checkGraph(bom).size());
    }

    @Test
    void graph_nestedComponentRefIsKnown() {
        Component parent = library("parent");
        Component nested = component(Component.Type.LIBRARY, "pkg:maven/org.foo/nested@1.0", "nested");
        parent.setComponents(List.of(nested));
        direct(parent);
        Dependency d = new Dependency(parent.getBomRef());
        d.addDependency(new Dependency(nested.getBomRef()));
        bom.getDependencies().add(d);
        assertTrue(SbomStructureChecker.checkGraph(bom).isEmpty());
    }

    // ---- CPE --------------------------------------------------------------

    @Test
    void cpe_ok() {
        framework("eap-xp", XP_CPE);
        framework(SbomStructureChecker.USER_SELECTED, null);
        assertTrue(SbomStructureChecker.checkCpe(bom).isEmpty());
    }

    @Test
    void cpe_frameworkWithoutCpe() {
        framework("eap-xp", null);
        List<String> issues = SbomStructureChecker.checkCpe(bom);
        assertEquals(1, issues.size());
        assertTrue(issues.get(0).contains("has no CPE"));
    }

    @Test
    void cpe_userSelectedWithCpe() {
        framework(SbomStructureChecker.USER_SELECTED, XP_CPE);
        List<String> issues = SbomStructureChecker.checkCpe(bom);
        assertEquals(1, issues.size());
        assertTrue(issues.get(0).contains("must not have a CPE"));
    }

    @Test
    void cpe_frameworkWithoutProductCpe() {
        product.setCpe(null);
        framework(SbomStructureChecker.USER_SELECTED, null);
        framework("eap-xp", XP_CPE);
        assertEquals(2, SbomStructureChecker.checkCpe(bom).size());
    }

    @Test
    void cpe_noFrameworkNoProductCpe_ok() {
        product.setCpe(null);
        assertTrue(SbomStructureChecker.checkCpe(bom).isEmpty());
    }

    // ---- tooling ----------------------------------------------------------

    @Test
    void tooling_absent_ok() {
        library("a");
        assertTrue(SbomStructureChecker.checkToolingAbsent(bom).isEmpty());
    }

    @Test
    void tooling_topLevelAndNested() {
        library("wildfly-config-gen");
        Component parent = library("parent");
        parent.setComponents(List.of(
                component(Component.Type.LIBRARY, "pkg:maven/org.wildfly.galleon-plugins/wildfly-galleon-plugins@1.0",
                        "wildfly-galleon-plugins")));
        assertEquals(2, SbomStructureChecker.checkToolingAbsent(bom).size());
    }

}
