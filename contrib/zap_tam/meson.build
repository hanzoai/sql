# Copyright (c) 2026, Hanzo AI, Inc.

zap_tam_sources = files(
  'zap_tam.c',
  'zap_tuple.c',
  'zap_store.c',
  'zap_store_local.c',
)

if host_system == 'windows'
  zap_tam_sources += rc_lib_gen.process(win32ver_rc, extra_args: [
    '--NAME', 'zap_tam',
    '--FILEDESC', 'zap_tam - Hanzo SQL native ZapDB Table Access Method',])
endif

zapdb_dep = cc.find_library('zapdb', required: false)
zap_tam_c_args = []
zap_tam_deps = []
if zapdb_dep.found() and cc.has_header('zapdb.h')
  zap_tam_c_args += '-DHAVE_LIBZAPDB'
  zap_tam_deps += zapdb_dep
endif

zap_tam = shared_module('zap_tam',
  zap_tam_sources,
  c_args: zap_tam_c_args,
  dependencies: zap_tam_deps,
  kwargs: contrib_mod_args,
)
contrib_targets += zap_tam

install_data(
  'zap_tam--1.0.sql',
  'zap_tam.control',
  kwargs: contrib_data_args,
)

tests += {
  'name': 'zap_tam',
  'sd': meson.current_source_dir(),
  'bd': meson.current_build_dir(),
  'regress': {
    'sql': [
      'zap_tam',
    ],
  },
}
