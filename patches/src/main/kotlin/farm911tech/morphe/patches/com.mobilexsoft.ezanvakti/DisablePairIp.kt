package farm911tech.morphe.patches.com.mobilexsoft.ezanvakti

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.bytecodePatch

/**
 * Disable PairIP check for Ezan Vakti (com.mobilexsoft.ezanvakti 9.5.22-ps, versionCode 755).
 *
 * Ezan Vakti is protected with PairIP:
 *  - Manifest Application is com.pairip.application.Application; its
 *    attachBaseContext() calls VMRunner.setContext() and
 *    SignatureCheck.verifyIntegrity(), which compares the APK signing
 *    certificate (SHA-256, Base64) against a hardcoded expected signature
 *    and throws SignatureTamperedException on mismatch.
 *  - androidx.core.app.CoreComponentFactory.<clinit>() (PairIP-injected)
 *    calls StartupLauncher.launch(), which runs a PairIP VM program.
 *  - VMRunner.<clinit>() loads the native pairipcore library; its
 *    JNI_OnLoad performs its own native signature/installer check and
 *    opens the Play Store on mismatch (observed even when the VM
 *    bytecode itself is skipped), and corrupts early app initialization
 *    (Firebase Crashlytics FileStore NPE via getFilesDir()).
 *
 * Bypass strategy: never load pairipcore and never run the VM program.
 *  - CoreComponentFactory.<clinit> and StartupLauncher.launch -> no-op
 *  - PairIP Application.attachBaseContext -> only super call
 *  - VMRunner.<clinit> (loadLibrary) -> no-op
 *  - VMRunner.invoke -> return null without executing VM bytecode
 *  - SignatureCheck gates -> pass (defense in depth)
 */
@Suppress("unused")
val disablePairIpPatch = bytecodePatch(
    name = "Disable PairIP check",
    description = "Bypasses Ezan Vakti's PairIP protection (SignatureCheck, " +
        "VM startup program and native pairipcore load) that blocks " +
        "re-signed builds with a \"install from Play Store\" error. " +
        "Tested on 9.5.22-ps (755).",
    default = true,
) {
    compatibleWith(EzanVaktiCompatibility.EZAN_VAKTI)

    execute {
        fun forceVoid(
            definingClass: String,
            name: String,
            parameters: List<String>,
        ): Boolean {
            return try {
                val fingerprint = Fingerprint(
                    definingClass = definingClass,
                    name = name,
                    returnType = "V",
                    parameters = parameters,
                )
                val method = fingerprint.method ?: return false
                method.addInstructions(0, "return-void")
                true
            } catch (_: Exception) {
                false
            }
        }

        fun forceTrue(
            definingClass: String,
            name: String,
            parameters: List<String>,
        ): Boolean {
            return try {
                val fingerprint = Fingerprint(
                    definingClass = definingClass,
                    name = name,
                    returnType = "Z",
                    parameters = parameters,
                )
                val method = fingerprint.method ?: return false
                method.addInstructions(
                    0,
                    """
                        const/4 v0, 0x1
                        return v0
                    """,
                )
                true
            } catch (_: Exception) {
                false
            }
        }

        var hits = 0

        // Never launch the PairIP VM startup program.
        if (forceVoid("Landroidx/core/app/CoreComponentFactory;", "<clinit>", emptyList())) hits++
        if (forceVoid("Lcom/pairip/StartupLauncher;", "launch", emptyList())) hits++

        // PairIP Application: only run the super attach, skip setContext
        // (which would initialize VMRunner and load pairipcore) and the
        // signature verification.
        try {
            val fingerprint = Fingerprint(
                definingClass = "Lcom/pairip/application/Application;",
                name = "attachBaseContext",
                returnType = "V",
                parameters = listOf("Landroid/content/Context;"),
            )
            val method = fingerprint.method
            if (method != null) {
                method.addInstructions(
                    0,
                    """
                        invoke-super {p0, p1}, Lcom/mobilexsoft/ezanvakti/EzanVaktiApplication;->attachBaseContext(Landroid/content/Context;)V
                        return-void
                    """,
                )
                hits++
            }
        } catch (_: Exception) {
        }

        // Never load the native pairipcore library.
        if (forceVoid("Lcom/pairip/VMRunner;", "<clinit>", emptyList())) hits++

        // Defense in depth: VM execution and Java signature gates.
        try {
            val fingerprint = Fingerprint(
                definingClass = "Lcom/pairip/VMRunner;",
                name = "invoke",
                returnType = "Ljava/lang/Object;",
                parameters = listOf(
                    "Ljava/lang/String;",
                    "[Ljava/lang/Object;",
                ),
            )
            val method = fingerprint.method
            if (method != null) {
                method.addInstructions(
                    0,
                    """
                        const/4 v0, 0x0
                        return-object v0
                    """,
                )
                hits++
            }
        } catch (_: Exception) {
        }

        if (
            forceVoid(
                "Lcom/pairip/SignatureCheck;",
                "verifyIntegrity",
                listOf("Landroid/content/Context;"),
            )
        ) hits++
        if (
            forceTrue(
                "Lcom/pairip/SignatureCheck;",
                "verifySignatureMatches",
                listOf("Ljava/lang/String;"),
            )
        ) hits++

        if (hits == 0) {
            throw PatchException(
                "Ezan Vakti: could not find PairIP gates " +
                    "(CoreComponentFactory/StartupLauncher, PairIP Application, " +
                    "VMRunner, SignatureCheck)."
            )
        }
    }
}
