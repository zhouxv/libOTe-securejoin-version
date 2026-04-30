#pragma once

namespace myOsuCrypto {

enum class OTType { Random, Correlated };

enum class ChoiceBitPacking { False, True };

enum class SilentSecType {
  SemiHonest,
  Malicious,
  // MaliciousFS
};
} // namespace myOsuCrypto