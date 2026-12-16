package space.arkhe.mobile.wer

data class MobileWerRecord(
    val version: Int = 1,
    val deviceAttestationHashHex: String,
    val appIdHex: String,
    val actionType: String,
    val inputDigestHex: String,
    val outputDigestHex: String,
    val policyDigestHex: String,
    val performedAt: Long
)

class MobileWerManager {
    fun recordExecution(
        deviceAttestationHash: String,
        appId: String,
        actionType: String,
        inputDigest: String,
        outputDigest: String,
        policyDigest: String
    ): MobileWerRecord {
        return MobileWerRecord(
            deviceAttestationHashHex = deviceAttestationHash,
            appIdHex = appId,
            actionType = actionType,
            inputDigestHex = inputDigest,
            outputDigestHex = outputDigest,
            policyDigestHex = policyDigest,
            performedAt = System.currentTimeMillis() / 1000
        )
    }
}
