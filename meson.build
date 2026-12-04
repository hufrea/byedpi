project(
	'byedpi',
	'c',
	version: '0.17.3',
	license: 'MIT',
	default_options: [
		'c_std=c99',
		'warning_level=2',
		'optimization=2',
		'strip=true',
	],
)

cc = meson.get_compiler('c')

add_project_arguments('-D_DEFAULT_SOURCE', language: 'c')

# Match the warning suppression flags from the original Makefile
warning_flags = cc.get_supported_arguments([
	'-Wno-unused',
	'-Wno-unused-parameter',
	'-pedantic',
])
add_project_arguments(warning_flags, language: 'c')

sources = files(
	'conev.c',
	'desync.c',
	'extend.c',
	'main.c',
	'mpool.c',
	'packets.c',
	'proxy.c',
)

deps = []

if host_machine.system() == 'windows'
	sources += files('win_service.c')
	deps += [
		cc.find_library('ws2_32', required: true),
		cc.find_library('mswsock', required: true),
		cc.find_library('advapi32', required: true),
	]
endif

executable(
	'ciadpi',
	sources,
	dependencies: deps,
	install: true,
)
