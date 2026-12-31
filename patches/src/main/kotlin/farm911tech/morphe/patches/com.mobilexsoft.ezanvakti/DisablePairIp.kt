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
 * The PairIP VM startup program (StartupLauncher.launch() from
 * CoreComponentFactory.<clinit> -> VMRunner.invoke(...)) performs its
 * own signature/installer check inside the VM and opens the Play Store
 * on mismatch, so it cannot be fooled via SignatureCheck alone.
 * VMRunner.invoke() is therefore shortened to its original first step -
 * creating/caching the binding-app context via InitContextProvider -
 * plus creating the app's files directory (a side effect of the VM
 * startup program; without it Firebase Crashlytics crashes with an NPE
 * on getFilesDir() during provider install). It then returns null
 * without executing the VM bytecode. Skipping invoke() entirely
 * (e.g. no-oping launch()) breaks early initialization the same way.
 *
 * The PairIP Application.attachBaseContext itself is left alone so that
 * VMRunner.setContext() and the super (EzanVaktiApplication) attach
 * still run normally.
 */
@Suppress("unused")
val disablePairIpPatch = bytecodePatch(
    name = "Disable PairIP check",
    description = "Bypasses Ezan Vakti's PairIP signature check " +
        "(SignatureCheck gates + skipping the PairIP VM startup program " +
        "in VMRunner.invoke) that blocks re-signed builds with a " +
        "\"install from Play Store\" error. Tested on 9.5.22-ps (755).",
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

        // PairIP VM execution: keep the original context creation step of
        // VMRunner.invoke() (needed for early initialization), but skip
        // executing the VM bytecode, which opens the Play Store on
        // signature mismatch.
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
                        invoke-static {}, Lcom/pairip/InitContextProvider;->tryToCreateContextForBindingApp()Landroid/content/Context;
                        move-result-object v1
                        invoke-static {v1}, Lcom/pairip/VMRunner;->setContext(Landroid/content/Context;)V
                        if-nez v1, :pairip_return
                        invoke-virtual {v1}, Landroid/content/Context;->getDataDir()Ljava/io/File;
                        move-result-object v1
                        if-nez v1, :pairip_return
                        new-instance v0, Ljava/io/File;
                        const-string v2, "files"
                        invoke-direct {v0, v1, v2}, Ljava/io/File;-><init>(Ljava/io/File;Ljava/lang/String;)V
                        invoke-virtual {v0}, Ljava/io/File;->mkdirs()Z
                        move-result v0
                        :pairip_return
                        const/4 v0, 0x0
                        return-object v0
                    """,
                )
                hits++
            }
        } catch (_: Exception) {
        }

        if (hits == 0) {
            throw PatchException(
                "Ezan Vakti: could not find PairIP gates " +
                    "(SignatureCheck.verifyIntegrity/verifySignatureMatches, VMRunner.invoke)."
            )
        }
    }
}
