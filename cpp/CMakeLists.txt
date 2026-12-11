cmake_minimum_required(VERSION 3.16)
project(PcapSanitizerStudio VERSION 1.2.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Widgets Network)

find_path(PCAP_INCLUDE_DIR NAMES pcap.h REQUIRED)
find_library(PCAP_LIBRARY NAMES pcap wpcap REQUIRED)

add_executable(PcapSanitizerStudio
    main.cpp
    mainwindow.h
    mainwindow.cpp
    sanitizer.h
    sanitizer.cpp
    translations.h
)

target_include_directories(PcapSanitizerStudio PRIVATE ${PCAP_INCLUDE_DIR})
target_link_libraries(PcapSanitizerStudio PRIVATE
    Qt6::Widgets
    Qt6::Network
    ${PCAP_LIBRARY}
)

if(WIN32)
    target_compile_definitions(PcapSanitizerStudio PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    if(MSVC)
        target_compile_options(PcapSanitizerStudio PRIVATE /utf-8)
    endif()
    target_link_libraries(PcapSanitizerStudio PRIVATE ws2_32)
    set_target_properties(PcapSanitizerStudio PROPERTIES WIN32_EXECUTABLE TRUE)
elseif(APPLE)
    set_target_properties(PcapSanitizerStudio PROPERTIES
        MACOSX_BUNDLE TRUE
        MACOSX_BUNDLE_BUNDLE_NAME "PCAP Sanitizer Studio"
        MACOSX_BUNDLE_GUI_IDENTIFIER "com.thehackers.pcapsanitizerstudio"
        MACOSX_BUNDLE_BUNDLE_VERSION "${PROJECT_VERSION}"
        MACOSX_BUNDLE_SHORT_VERSION_STRING "${PROJECT_VERSION}"
    )
endif()

if(UNIX AND NOT APPLE)
    include(GNUInstallDirs)
    install(TARGETS PcapSanitizerStudio RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

    set(CPACK_GENERATOR "DEB")
    set(CPACK_PACKAGE_NAME "pcap-sanitizer-studio")
    set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
    set(CPACK_PACKAGE_CONTACT "Ali Al-Kazaly <aLiGeNiUs@users.noreply.github.com>")
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "Native C++17/Qt6 PCAP sanitization and local Ollama AI triage studio")
    set(CPACK_DEBIAN_PACKAGE_SHLIBDEPS ON)
    set(CPACK_DEBIAN_FILE_NAME DEB-DEFAULT)
    include(CPack)
endif()
