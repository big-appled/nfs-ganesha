# SPDX-License-Identifier: LGPL-3.0-or-later
#-------------------------------------------------------------------------------
#
# FSAL_SWFS - SeaweedFS NFS gateway FSAL
#
# The object model, attributes, and data path are shared with FSAL_VFS: the
# actual I/O is performed on the regular weed mount.  Only the wire handle
# encoding and the handle -> object resolution are SWFS specific, provided by
# subfsal_swfs.c.
#
#-------------------------------------------------------------------------------
add_definitions(
  -D__USE_GNU
)

include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}/../FSAL_VFS
  ${CMAKE_CURRENT_SOURCE_DIR}/../FSAL_VFS/vfs
)

set(fsalswfs_LIB_SRCS
  ../FSAL_VFS/export.c
  ../FSAL_VFS/handle.c
  ../FSAL_VFS/handle_syscalls.c
  ../FSAL_VFS/file.c
  ../FSAL_VFS/xattrs.c
  ../FSAL_VFS/namedattr.c
  ../FSAL_VFS/vfs_methods.h
  ../FSAL_VFS/state.c
  ../FSAL_VFS/subfsal_helpers.c
  ../FSAL_VFS/empty_check_hsm.c
  ../FSAL_VFS/vfs/attrs.c
  subfsal_swfs.c
  swfs_wire.c
  swfs_resolver.c
  main.c
)

set(fsalswfs_OBJS
  $<TARGET_OBJECTS:fsal_os>
)

if(ENABLE_VFS_POSIX_ACL)
  set(fsalswfs_LIB_SRCS
    ${fsalswfs_LIB_SRCS}
    ../../posix_acls.c
  )
  set(fsalswfs_OBJS
    ${fsalswfs_OBJS}
    $<TARGET_OBJECTS:gos>
  )
endif(ENABLE_VFS_POSIX_ACL)

add_library(fsalswfs MODULE ${fsalswfs_LIB_SRCS} ${fsalswfs_OBJS})
add_sanitizers(fsalswfs)

target_link_libraries(fsalswfs
  ganesha_nfsd
  ${SYSTEM_LIBRARIES}
  ${LDFLAG_DISALLOW_UNDEF}
)

set_target_properties(fsalswfs PROPERTIES VERSION 4.2.0 SOVERSION 4)

install(TARGETS fsalswfs
  COMPONENT fsal
  DESTINATION ${FSAL_DESTINATION}
)
