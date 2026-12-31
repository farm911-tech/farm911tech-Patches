package farm911tech.morphe.patches.com.mobilexsoft.ezanvakti

import app.morphe.patcher.Fingerprint
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.patch.PatchException
import app.morphe.patcher.patch.bytecodePatch

/**
 * Disable PairIP check for Ezan Vakti (com.mobilexsoft.ezanvakti 9.5.22-ps, versionCode 755).
 *
 * Ezan Vakti is protected with PairIP: the manifest Application is
 * com.pairip.application.Application, whose attachBaseContext() calls
 * SignatureCheck.verifyIntegrity(), which compares the APK signing
 * certificate (SHA-256, Base64) against a hardcoded expected signature
 * and throws SignatureTamperedException on mismatch. Any re-signed
 * (patched) build therefore fails to open / shows the
 * "install from Play Store" error.
 *
 * Verified in 9.5.22:
 *  - Lcom/pairip/SignatureCheck;->verifyIntegrity(Landroid/content/Context;)V
 *    (called from PairIP Application.attachBaseContext)
 *  - Lcom/pairip/SignatureCheck;->verifySignatureMatches(Ljava/lang/String;)Z
 *
 * StartupLauncher.launch() (called from CoreComponentFactory.<clinit>)
 * is deliberately NOT patched: skipping the PairIP VM startup program
 * breaks early app initialization and crashes during provider install
 * (Firebase Crashlytics FileStore NPE on getFilesDir()). The VM program
 * decides via the SignatureCheck gates above, so forcing those to pass
 * is enough.
 *
 * The PairIP Application.attachBaseContext itself is left alone so that
 * VMRunner.setContext() and the super (EzanVaktiApplication) attach
 * still run normally.
 */
@Suppress("unused")
val disablePairIpPatch = bytecodePatch(
    name = "Disable PairIP check",
    description = "Bypasses Ezan Vakti's PairIP signature check " +
        "(SignatureCheck.verifyIntegrity/verifySignatureMatches) that blocks " +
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

        // PairIP signature verification (called from attachBaseContext).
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
                    "(SignatureCheck.verifyIntegrity/verifySignatureMatches)."
            )
        }
    }
}
