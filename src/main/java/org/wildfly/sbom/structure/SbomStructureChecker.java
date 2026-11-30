/*
 * Copyright The WildFly Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.wildfly.sbom.structure;

import org.cyclonedx.model.Bom;
import org.cyclonedx.model.BomReference;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Structural checks of the SBOM, independent of the content of the installation.
 *
 * <p>When a release has a CPE, components that are not part of the product are
 * isolated in <i>frameworks</i> (components of type {@code framework}). A
 * framework {@code provides} the components that belong to it, the product
 * {@code dependsOn} the frameworks and the components that are its own.
 * One framework, {@value #USER_SELECTED}, has no CPE: it holds the components
 * selected by the user at provisioning time (e.g. JDBC drivers).</p>
 */
public final class SbomStructureChecker {

    /** Name of the framework that holds components selected by the user. It has no CPE. */
    public static final String USER_SELECTED = "user-selected-components";

    /** Provisioning tooling, cached for the installation but never part of the product. */
    static final Set<String> PROVISIONING_TOOLS = Set.of("wildfly-config-gen", "wildfly-galleon-plugins");

    private SbomStructureChecker() {
    }

    public static boolean isFramework(Component c) {
        return c.getType() == Component.Type.FRAMEWORK;
    }

    /**
     * Every ref used in the dependency graph must be the bom-ref of a component.
     */
    public static List<String> checkGraph(Bom bom) {
        Set<String> known = allRefs(bom);
        Set<String> issues = new LinkedHashSet<>();
        for (Dependency d : dependencies(bom)) {
            if (!known.contains(d.getRef())) {
                issues.add("dependency entry for unknown component '" + d.getRef() + "'");
            }
            for (Dependency target : orEmpty(d.getDependencies())) {
                if (!known.contains(target.getRef())) {
                    issues.add("'" + d.getRef() + "' depends on unknown component '" + target.getRef() + "'");
                }
            }
            for (BomReference target : orEmpty(d.getProvides())) {
                if (!known.contains(target.getRef())) {
                    issues.add("'" + d.getRef() + "' provides unknown component '" + target.getRef() + "'");
                }
            }
        }
        return new ArrayList<>(issues);
    }

    /**
     * Every framework is a direct dependency of the product and every other top-level component is
     * either a direct dependency of the product or provided by exactly one framework, never both.
     */
    public static List<String> checkPlacement(Bom bom) {
        List<String> issues = new ArrayList<>();
        Component product = product(bom);
        if (product == null || product.getBomRef() == null) {
            issues.add("no product component in metadata");
            return issues;
        }
        Map<String, Dependency> graph = graph(bom);
        Set<String> direct = new HashSet<>();
        for (Dependency d : orEmpty(graph.getOrDefault(product.getBomRef(), new Dependency(null)).getDependencies())) {
            direct.add(d.getRef());
        }
        Map<String, List<String>> providedBy = new HashMap<>();
        for (Component fw : frameworks(bom)) {
            if (!direct.contains(fw.getBomRef())) {
                issues.add("framework '" + fw.getName() + "' is not a direct dependency of the product");
            }
            Dependency d = graph.get(fw.getBomRef());
            if (d != null) {
                for (BomReference p : orEmpty(d.getProvides())) {
                    providedBy.computeIfAbsent(p.getRef(), k -> new ArrayList<>()).add(fw.getName());
                }
            }
        }
        for (Component c : orEmpty(bom.getComponents())) {
            if (isFramework(c) || c.getBomRef() == null) {
                continue;
            }
            List<String> providers = providedBy.getOrDefault(c.getBomRef(), Collections.emptyList());
            boolean isDirect = direct.contains(c.getBomRef());
            if (isDirect && !providers.isEmpty()) {
                issues.add(c.getPurl() + "  [direct dependency of the product and provided by " + providers + "]");
            } else if (providers.size() > 1) {
                issues.add(c.getPurl() + "  [provided by several frameworks " + providers + "]");
            } else if (!isDirect && providers.isEmpty()) {
                issues.add(c.getPurl() + "  [neither a direct dependency of the product nor provided by a framework]");
            }
        }
        return issues;
    }

    /**
     * Frameworks have a CPE, except {@value #USER_SELECTED}. When frameworks exist the product has a CPE, and
     * {@value #USER_SELECTED} only exists for a product that has a CPE (without a CPE, such components are part
     * of the product).
     */
    public static List<String> checkCpe(Bom bom) {
        List<String> issues = new ArrayList<>();
        Component product = product(bom);
        if (product == null) {
            issues.add("no product component in metadata");
            return issues;
        }
        boolean productHasCpe = hasText(product.getCpe());
        for (Component fw : frameworks(bom)) {
            if (USER_SELECTED.equals(fw.getName())) {
                if (hasText(fw.getCpe())) {
                    issues.add("framework '" + fw.getName() + "' must not have a CPE");
                }
                if (!productHasCpe) {
                    issues.add("framework '" + fw.getName() + "' exists but the product has no CPE");
                }
            } else {
                if (!hasText(fw.getCpe())) {
                    issues.add("framework '" + fw.getName() + "' has no CPE");
                }
                if (!productHasCpe) {
                    issues.add("framework '" + fw.getName() + "' exists but the product has no CPE");
                }
            }
        }
        return issues;
    }

    /**
     * Provisioning tooling must not be an SBOM component, at any level.
     */
    public static List<String> checkToolingAbsent(Bom bom) {
        List<String> issues = new ArrayList<>();
        collectTooling(bom.getComponents(), issues);
        return issues;
    }

    public static List<Component> frameworks(Bom bom) {
        List<Component> result = new ArrayList<>();
        for (Component c : orEmpty(bom.getComponents())) {
            if (isFramework(c)) {
                result.add(c);
            }
        }
        return result;
    }

    // -----------------------------------------------------------------------

    private static void collectTooling(List<Component> components, List<String> issues) {
        for (Component c : orEmpty(components)) {
            if (PROVISIONING_TOOLS.contains(c.getName())) {
                issues.add(c.getPurl() + "  [provisioning tooling must not be an SBOM component]");
            }
            collectTooling(c.getComponents(), issues);
        }
    }

    private static Component product(Bom bom) {
        return bom.getMetadata() == null ? null : bom.getMetadata().getComponent();
    }

    private static Set<String> allRefs(Bom bom) {
        Set<String> refs = new HashSet<>();
        Component product = product(bom);
        if (product != null && product.getBomRef() != null) {
            refs.add(product.getBomRef());
        }
        collectRefs(bom.getComponents(), refs);
        return refs;
    }

    private static void collectRefs(List<Component> components, Set<String> refs) {
        for (Component c : orEmpty(components)) {
            if (c.getBomRef() != null) {
                refs.add(c.getBomRef());
            }
            collectRefs(c.getComponents(), refs);
        }
    }

    private static List<Dependency> dependencies(Bom bom) {
        return orEmpty(bom.getDependencies());
    }

    private static Map<String, Dependency> graph(Bom bom) {
        Map<String, Dependency> graph = new HashMap<>();
        for (Dependency d : dependencies(bom)) {
            graph.put(d.getRef(), d);
        }
        return graph;
    }

    private static boolean hasText(String s) {
        return s != null && !s.isBlank();
    }

    private static <T> List<T> orEmpty(List<T> l) {
        return l == null ? Collections.emptyList() : l;
    }
}
