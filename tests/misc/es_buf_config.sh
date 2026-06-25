#!/bin/bash

set -euo pipefail

source_root="${ESDM_SOURCE_ROOT:?ESDM_SOURCE_ROOT is not set}"
build_root="${ESDM_BUILD_ROOT:?ESDM_BUILD_ROOT is not set}"
work_root="$(mktemp -d "${build_root}/es-buf-config.XXXXXX")"

cleanup()
{
	rm -rf "${work_root}"
}
trap cleanup EXIT

block_options=(
	-Des_jent_entropy_blocks=8
	-Des_irq_entropy_blocks=16
	-Des_sched_entropy_blocks=32
	-Des_hwrand_entropy_blocks=64
	-Des_tpm2_entropy_blocks=128
	-Des_pkcs11_entropy_blocks=256
	-Des_jent_kernel_entropy_blocks=512
)

block_defines=(
	ESDM_JENT_ENTROPY_BLOCKS=8
	ESDM_IRQ_ENTROPY_BLOCKS=16
	ESDM_SCHED_ENTROPY_BLOCKS=32
	ESDM_HWRAND_ENTROPY_BLOCKS=64
	ESDM_TPM2_ENTROPY_BLOCKS=128
	ESDM_PKCS11_ENTROPY_BLOCKS=256
	ESDM_JENT_KERNEL_ENTROPY_BLOCKS=512
)

base_options=(
	-Dselinux=disabled
)

assert_define()
{
	local config_h="$1"
	local define="$2"
	local value="$3"

	grep -Eq "^#define ${define}[[:space:]]+${value}$" "${config_h}"
}

configure_case()
{
	local build_dir="$1"
	shift

	meson setup "${build_dir}" "${source_root}" \
		"${base_options[@]}" \
		"${block_options[@]}" \
		"$@" \
		>/dev/null
}

assert_all_zero()
{
	local config_h="$1"
	local block_define

	for block_define in "${block_defines[@]}"
	do
		assert_define "${config_h}" "${block_define%%=*}" 0
	done
}

assert_all_honored()
{
	local config_h="$1"
	local block_define

	for block_define in "${block_defines[@]}"
	do
		assert_define "${config_h}" "${block_define%%=*}" "${block_define#*=}"
	done
}

run_case()
{
	local name="$1"
	local assertion="$2"
	shift 2
	local build_dir="${work_root}/${name}"
	local config_h

	configure_case "${build_dir}" "$@"
	config_h="${build_dir}/common/config.h"
	if [ ! -f "${config_h}" ]
	then
		echo "Missing generated config: ${config_h}" >&2
		exit 1
	fi

	"${assertion}" "${config_h}"
}

run_case sp80090c assert_all_zero -Dsp80090c=true
run_case sp80090c_force assert_all_honored -Dsp80090c=true -Des_buf_force=true
run_case fips140 assert_all_zero -Dfips140=true
run_case fips140_force assert_all_honored -Dfips140=true -Des_buf_force=true
