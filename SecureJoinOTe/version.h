#pragma once

#include "coproto/coproto.h"
#include "macoro/macros.h"
#include <cryptoTools/Common/Defines.h>
#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Common/MatrixView.h>
#include <cryptoTools/Crypto/PRNG.h>

#define LIBOTE_VERSION_MAJOR 2
#define LIBOTE_VERSION_MINOR 0
#define LIBOTE_VERSION_PATCH 0

#define LIBOTE_VERSION                                                         \
  (LIBOTE_VERSION_MAJOR * 10000 + LIBOTE_VERSION_MINOR * 100 +                 \
   LIBOTE_VERSION_PATCH)

namespace SecureJoinOTe {
using namespace oc;
using coproto::task;
using Socket = coproto::Socket;
using oc::BitVector;
using oc::block;
using oc::Matrix;
using oc::MatrixView;
using oc::PRNG;
using oc::span;
using oc::u64;
} // namespace SecureJoinOTe