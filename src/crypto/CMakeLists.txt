set(STM_CRYPTO_SRCS
    init.c
    random.c
    ct.c
    aead_aegis256.c
    aead_xchacha20_siv.c
    aead.c
    seal.c
    hkdf.c
    argon2.c
    x25519.c
    mlkem768.c
    hybrid_wrap.c)

add_library(stm_crypto STATIC ${STM_CRYPTO_SRCS})

target_include_directories(stm_crypto PUBLIC
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(stm_crypto
    PRIVATE stm_warnings stm_sanitize stm_coverage
    PRIVATE PkgConfig::LIBSODIUM blake3
    PUBLIC  stm_util)

if(STM_ENABLE_PQ)
    target_compile_definitions(stm_crypto PRIVATE STM_HAVE_LIBOQS=1)
    # Prefer pkg-config target; fall back to find_package names. liboqs
    # has renamed its CMake export target across versions (OQS::oqs,
    # liboqs::oqs) so we try each.
    if(TARGET PkgConfig::LIBOQS)
        target_link_libraries(stm_crypto PUBLIC PkgConfig::LIBOQS)
    elseif(TARGET OQS::oqs)
        target_link_libraries(stm_crypto PUBLIC OQS::oqs)
    elseif(TARGET liboqs::oqs)
        target_link_libraries(stm_crypto PUBLIC liboqs::oqs)
    else()
        message(FATAL_ERROR "STM_ENABLE_PQ=ON but no liboqs target available.")
    endif()
else()
    target_compile_definitions(stm_crypto PRIVATE STM_HAVE_LIBOQS=0)
endif()
