// Completes the SBOM (CycloneDX JSON) of the plugin archive. The package phase runs this script after the
// assembly and after cyclonedx-maven-plugin (see privacyIDEA-dist/pom.xml). The script changes the SBOM file
// in place, so the installed and signed SBOM is the complete one.
//
// 1. It makes sure that the SBOM lists exactly the jars of the archive.
// 2. A shaded jar bundles libraries that its pom does not list, so the SBOM from the Maven model does not
//    list them either. For each shaded jar, the script gets the SBOM that the jar publishes (classifier
//    "cyclonedx", type "json"). It adds the components of that SBOM as nested components of the jar, and adds
//    their entries to the dependency graph.
//
// Variables from the pom: sbomFile, archive, shadedArtifacts (groupId:artifactId, comma separated) and
// requireShadedBoms (if "true", a missing SBOM stops the build: the SBOM of the archive or of a shaded jar).

import groovy.json.JsonGenerator
import groovy.json.JsonOutput
import groovy.json.JsonSlurperClassic
import java.util.zip.ZipFile
import org.apache.maven.plugin.MojoFailureException
import org.eclipse.aether.RepositorySystem
import org.eclipse.aether.artifact.DefaultArtifact
import org.eclipse.aether.resolution.ArtifactRequest
import org.eclipse.aether.resolution.ArtifactResolutionException

def fail = { String message -> throw new MojoFailureException("SBOM: " + message) }
boolean strict = (requireShadedBoms as String).toBoolean()

File sbom = new File(sbomFile as String)
// cyclonedx-maven-plugin skips in offline mode (and with cyclonedx.skip). Then the file of an earlier build no
// longer matches the archive.
if (!sbom.isFile() || sbom.lastModified() < session.startTime.time) {
    String message = "cyclonedx-maven-plugin made no SBOM in this build" +
            (session.offline ? ", because Maven runs offline" : "") + "."
    if (strict) {
        fail(message)
    }
    sbom.delete()
    log.warn("SBOM: " + message + " The build has no SBOM.")
    return
}
Map bom = new JsonSlurperClassic().parse(sbom, 'UTF-8') as Map
List components = (bom.components ?: []) as List
bom.components = components
List dependencies = (bom.dependencies ?: []) as List
bom.dependencies = dependencies

// 1. The SBOM lists exactly the jars of the archive.
Set<String> archiveJars = new TreeSet<>()
new ZipFile(archive as String).withCloseable { ZipFile zip ->
    Collections.list(zip.entries()).each { entry ->
        if (!entry.directory && entry.name.endsWith('.jar')) {
            archiveJars << entry.name.substring(entry.name.lastIndexOf('/') + 1)
        }
    }
}
Set<String> sbomJars = new TreeSet<>(components.collect { "${it.name}-${it.version}.jar".toString() })
if (archiveJars != sbomJars) {
    Set<String> onlyInArchive = archiveJars - sbomJars
    fail("the SBOM does not list the jars of the archive. Only in the archive: ${onlyInArchive}. " +
            "Only in the SBOM: ${sbomJars - archiveJars}." + (onlyInArchive ? " An earlier build can leave old " +
            "jars in privacyIDEA-impl/target/dependency: if so, run mvn clean install." : ""))
}

// Every bom-ref, also of the nested components. A bom-ref must be unique in the whole SBOM.
Set<String> refs = new HashSet<>()
Closure addRefs
addRefs = { List list, String source ->
    list?.each { Map component ->
        String ref = component.'bom-ref'
        if (ref != null && !refs.add(ref)) {
            fail("the bom-ref ${ref} from ${source} is already in the SBOM.")
        }
        addRefs(component.components as List, source)
    }
}
addRefs([bom.metadata?.component].findAll { it != null }, sbom.name)
addRefs(components, sbom.name)

// 2. Add the SBOM of each shaded jar.
RepositorySystem repositorySystem = session.container.lookup(RepositorySystem)
(shadedArtifacts as String).tokenize(',')*.trim().findAll { it }.each { String coordinates ->
    List<String> parts = coordinates.tokenize(':')
    if (parts.size() != 2) {
        fail("sbom.shadedArtifacts must list groupId:artifactId values, not ${coordinates}.")
    }
    String groupId = parts[0]
    String artifactId = parts[1]
    Map component = components.find { it.group == groupId && it.name == artifactId } as Map
    if (component == null) {
        fail("the shaded artifact ${coordinates} is not in the archive. Update sbom.shadedArtifacts in privacyIDEA-dist/pom.xml.")
    }
    String version = component.version
    ArtifactRequest request = new ArtifactRequest(new DefaultArtifact(groupId, artifactId, 'cyclonedx', 'json', version),
            project.remoteProjectRepositories, null)
    File shadedSbomFile
    try {
        shadedSbomFile = repositorySystem.resolveArtifact(session.repositorySession, request).artifact.file
    } catch (ArtifactResolutionException ignored) {
        String message = "no SBOM found for ${coordinates}:${version}, so the SBOM does not list the libraries " +
                "inside this shaded jar. Use a version that publishes its SBOM (classifier cyclonedx, type json)."
        if (strict) {
            fail(message)
        }
        log.warn("SBOM: " + message)
        return
    }

    Map shadedBom = new JsonSlurperClassic().parse(shadedSbomFile, 'UTF-8') as Map
    Map described = shadedBom.metadata?.component as Map
    if (described?.purl != component.purl) {
        fail("${shadedSbomFile} describes ${described?.purl}, not ${component.purl}.")
    }
    List nested = (shadedBom.components ?: []) as List
    addRefs(nested, shadedSbomFile.name)
    component.components = ((component.components ?: []) as List) + nested

    // Dependency graph: the jar gets the dependencies that its own SBOM gives it. The nested components keep
    // their entries.
    String ref = component.'bom-ref'
    String describedRef = described.'bom-ref'
    Map entry = dependencies.find { it.ref == ref } as Map
    if (entry == null) {
        entry = [ref: ref, dependsOn: []]
        dependencies << entry
    }
    shadedBom.dependencies?.each { Map dependency ->
        List dependsOn = ((dependency.dependsOn ?: []) as List).collect { it == describedRef ? ref : it }
        if (dependency.ref == describedRef) {
            entry.dependsOn = (((entry.dependsOn ?: []) as List) + dependsOn).unique()
        } else {
            dependencies << [ref: dependency.ref, dependsOn: dependsOn]
        }
    }
    log.info("SBOM: added the ${nested.size()} components of ${shadedSbomFile.name} to ${coordinates}:${version}.")
}

JsonGenerator generator = new JsonGenerator.Options().disableUnicodeEscaping().build()
sbom.setText(JsonOutput.prettyPrint(generator.toJson(bom), true) + '\n', 'UTF-8')
