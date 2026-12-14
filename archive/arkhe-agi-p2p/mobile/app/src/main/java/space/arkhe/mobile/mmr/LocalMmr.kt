package space.arkhe.mobile.mmr

class LocalMmr {
    private val leaves = mutableListOf<String>()

    @Synchronized
    fun append(leafHashHex: String): Int {
        val index = leaves.size
        leaves.add(leafHashHex)
        return index
    }

    fun getLeavesCount(): Int = leaves.size

    external fun nativeComputeBaggedPeak(leaves: Array<String>): String
    external fun nativeGenerateProof(leafIndex: Int): String
}
