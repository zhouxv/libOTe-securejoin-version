enable_language(ASM)

file(GLOB_RECURSE SRCS *.cpp *.c)

set(SRCS "${SRCS}")

add_library(SecureJoinOTe STATIC ${SRCS})



# make projects that include SecureJoinOTe use this as an include folder
target_include_directories(SecureJoinOTe PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/..>
    $<INSTALL_INTERFACE:include>)
target_include_directories(SecureJoinOTe PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/..>
    $<INSTALL_INTERFACE:include>)

target_link_libraries(SecureJoinOTe cryptoTools)

if(MSVC)
    target_compile_options(SecureJoinOTe PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/std:c++${LIBOTE_STD_VER}>)
else()
    target_compile_options(SecureJoinOTe PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-std=c++${LIBOTE_STD_VER}>)

    if(ENABLE_SSE)
        target_compile_options(SecureJoinOTe PRIVATE -maes -msse2 -msse3 -msse4.1 -mpclmul)
    endif()
    if(ENABLE_AVX)
        target_compile_options(SecureJoinOTe PRIVATE -mavx2)
    endif()
endif()
if(ENABLE_BITPOLYMUL)
    target_link_libraries(SecureJoinOTe bitpolymul)
endif()
if(ENABLE_SIMPLESTOT_ASM)
    target_link_libraries(SecureJoinOTe SimplestOT)
endif()

if(ENABLE_MR_KYBER)
    target_link_libraries(SecureJoinOTe KyberOT)
endif()


if(LIBOTE_SHARED)

    add_library(SecureJoinOTeShared SHARED ${SRCS})
    target_link_libraries(SecureJoinOTeShared SecureJoinOTe)
    if(MSVC)
        target_compile_options(SecureJoinOTeShared PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/std:c++${LIBOTE_STD_VER}>)
    else()
        target_compile_options(SecureJoinOTeShared PRIVATE $<$<COMPILE_LANGUAGE:CXX>:-std=c++${LIBOTE_STD_VER}>)

        if(ENABLE_SSE)
            target_compile_options(SecureJoinOTeShared PRIVATE -maes -msse2 -msse3 -msse4.1 -mpclmul)
        endif()
        if(ENABLE_AVX)
            target_compile_options(SecureJoinOTeShared PRIVATE -mavx2)
        endif()
    endif()
endif()

#############################################
#            Install                        #
#############################################

# install library
#install(TARGETS SecureJoinOTe DESTINATION lib)

# install headers
#install(DIRECTORY . DESTINATION include/SecureJoinOTe FILES_MATCHING PATTERN "*.h")
