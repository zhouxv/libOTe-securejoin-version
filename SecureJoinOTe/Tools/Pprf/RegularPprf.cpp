#include "cryptoTools/Crypto/AES.h"

namespace SecureJoinOTe {
// A public PRF/PRG that we will use for deriving the GGM tree.
extern const std::array<oc::AES, 2> gGgmAes = []() {
  std::array<oc::AES, 2> aes;
  aes[0].setKey(oc::toBlock(3242342));
  aes[1].setKey(oc::toBlock(8993849));
  return aes;
}();
} // namespace SecureJoinOTe
