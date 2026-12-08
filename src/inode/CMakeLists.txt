add_library(stm_inode STATIC inode.c)

target_include_directories(stm_inode PUBLIC
    ${CMAKE_SOURCE_DIR}/include)

target_link_libraries(stm_inode
    PRIVATE stm_warnings stm_sanitize stm_coverage
    PUBLIC  stm_block stm_bootstrap stm_btree stm_btree_store
            stm_btree_engine stm_ebr stm_engine_store stm_metakey
            stm_dataset stm_sb stm_util Threads::Threads)

# The <stratum/inode_testing.h> hooks, behind the same flag as the
# dirent and extent ones; PUBLIC so the tests see the prototypes.
if(STRATUM_BUILD_TESTING_HOOKS)
    target_compile_definitions(stm_inode PUBLIC STRATUM_BUILD_TESTING_HOOKS)
endif()
