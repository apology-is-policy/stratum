add_library(stm_tree_image STATIC
    tree_image.c)

target_include_directories(stm_tree_image PUBLIC
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(stm_tree_image
    PRIVATE stm_warnings stm_sanitize stm_coverage
    PUBLIC  stm_btree_engine stm_btree stm_btree_store stm_bootstrap
            stm_block)

if(STRATUM_BUILD_TESTING_HOOKS)
    target_compile_definitions(stm_tree_image PUBLIC STRATUM_BUILD_TESTING_HOOKS)
endif()
