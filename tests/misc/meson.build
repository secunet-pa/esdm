bash_program = find_program('bash', required: true)

test('Meson ES buffer policy for SP800-90C and FIPS', bash_program,
	args: [meson.project_source_root() + '/tests/misc/es_buf_config.sh'],
	env: [
		'ESDM_SOURCE_ROOT=' + meson.project_source_root(),
		'ESDM_BUILD_ROOT=' + meson.project_build_root(),
	],
	is_parallel: false)
