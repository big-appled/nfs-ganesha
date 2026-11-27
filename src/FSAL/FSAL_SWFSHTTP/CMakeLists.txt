# SPDX-License-Identifier: LGPL-3.0-or-later
#-------------------------------------------------------------------------------
#
# FSAL_SWFSHTTP - SeaweedFS NFS gateway FSAL speaking the filer HTTP API
#
# This is a standalone FSAL (not stacked on VFS): metadata and data go straight
# to the SeaweedFS filer over HTTP, with no weed mount / FUSE in the path.
#
#-------------------------------------------------------------------------------
add_definitions(
  -D__USE_GNU
)

include_directories(
  ${CMAKE_CURRENT_SOURCE_DIR}
)

find_library(CURL_LIB curl)
if(NOT CURL_LIB)
  message(FATAL_ERROR "libcurl not found; FSAL_SWFSHTTP needs libcurl")
endif()

set(fsalswfshttp_LIB_SRCS
  swfshttp_main.c
  swfshttp_export.c
  swfshttp_handle.c
  swfshttp_http.c
  swfshttp_json.c
  swfshttp_path.c
  swfshttp_int.h
)

add_library(fsalswfshttp MODULE ${fsalswfshttp_LIB_SRCS})
add_sanitizers(fsalswfshttp)

target_link_libraries(fsalswfshttp
  ganesha_nfsd
  ${SYSTEM_LIBRARIES}
  ${CURL_LIB}
  ${LDFLAG_DISALLOW_UNDEF}
)

set_target_properties(fsalswfshttp PROPERTIES VERSION 4.2.0 SOVERSION 4)

install(TARGETS fsalswfshttp
  COMPONENT fsal
  DESTINATION ${FSAL_DESTINATION}
)
