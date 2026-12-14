package dev.wirepost.prizrak

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.util.stream.Collectors
import org.junit.Assert.assertTrue
import org.junit.Test

class WsspProductionBoundaryTest {
    @Test
    fun productionSourcesDoNotReferenceDebugOnlyWsspPrototype() {
        val mainSource = resolveMainSourceDir()
        val forbiddenReferences = listOf(
            "WsspPrototypeV2",
            "WsspHeaderV2",
            "WsspSessionKeysV2",
            "dev.wirepost.prizrak",
        )
        val offenders = Files.walk(mainSource).use { paths ->
            paths
                .filter(Files::isRegularFile)
                .filter { it.toString().endsWith(".kt") || it.toString().endsWith(".java") }
                .filter { path ->
                    val text = path.toFile().readText()
                    forbiddenReferences.any(text::contains)
                }
                .map { mainSource.relativize(it).toString() }
                .collect(Collectors.toList())
        }

        assertTrue(
            "WSSP must remain debug/test-only; production references found: $offenders",
            offenders.isEmpty(),
        )
    }

    private fun resolveMainSourceDir(): Path {
        val workingDir = Paths.get(System.getProperty("user.dir")).toAbsolutePath()
        val candidates = listOf(
            workingDir.resolve("app/src/main"),
            workingDir.resolve("src/main"),
        )
        return candidates.firstOrNull(Files::isDirectory)
            ?: error("Could not locate Android main source directory from $workingDir")
    }
}
