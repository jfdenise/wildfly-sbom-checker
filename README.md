# wildfly-sbom-checker

Check a WildFly installation that contains a generated SBOM and display findings.

```
java -jar target/wildfly-sbom-checker-1.0.0-SNAPSHOT.jar <install-root>
```

The SBOM is `sbom.cdx.json`, or `sbom.cdx.json.gz` when it is compressed (the default of the provisioning
plugin, option `jboss-cyclonedx-compress`).

Not that if WildFly channels are configured, the check is also applied against the generated channel manifest.

To have a better understanding of the diff between the Channel manifest and SBOM enables verbose.

```
java -jar target/wildfly-sbom-checker-1.0.0-SNAPSHOT.jar --verbose <install-root>
```

## Checks

| # | Check |
|---|-------|
| 1 | Every maven component of the SBOM is on disk |
| 2 | Every JAR on disk is declared in the SBOM |
| 3 | SBOM versions match `.installation/manifest.yaml` |
| 4 | Every reference of the dependency graph is a component of the SBOM |
| 5 | Every top-level component is a direct dependency of the product or provided by exactly one framework |
| 6 | The product and the frameworks have a CPE (`user-selected-components` has none) |
| 7 | Provisioning tooling (`wildfly-config-gen`, `wildfly-galleon-plugins`) is not an SBOM component |

Checks 1, 2 and 4 to 7 determine the result. Check 3 is reported but does not fail the run.

### Frameworks

When a release has a CPE, components that are not part of the product are isolated in frameworks
(components of type `framework`). Frameworks are not installed artifacts: they are never looked up on disk.
The `user-selected-components` framework holds components selected by the user at provisioning time
(e.g. JDBC drivers). It has no CPE. Its components are recorded in the manifest like any other component, so
they are checked against it by check 3.

### Shaded components

A component nested in another component and with no occurrence is not installed as a standalone file. It is
handled as shaded, whatever the plugin version that generated the SBOM.
