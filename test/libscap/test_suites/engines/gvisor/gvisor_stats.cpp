// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2026 The Falco Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include <gtest/gtest.h>
#include <libscap/scap.h>
#include <libscap/engine/gvisor/gvisor.h>

#include <cstring>
#include <new>

namespace {

class poisoned_engine {
public:
	explicit poisoned_engine(char *lasterr) {
		memset(m_storage, 0xff, sizeof(m_storage));
		m_engine = new(m_storage) scap_gvisor::engine(lasterr);
	}

	~poisoned_engine() { m_engine->~engine(); }

	scap_gvisor::engine *get() { return m_engine; }

private:
	alignas(scap_gvisor::engine) unsigned char m_storage[sizeof(scap_gvisor::engine)];
	scap_gvisor::engine *m_engine;
};

}  // namespace

TEST(gvisor_stats, stats_v2_reports_kernel_counter_flags) {
	char lasterr[SCAP_LASTERR_SIZE];
	poisoned_engine engine(lasterr);

	uint32_t nstats = 0;
	int32_t rc = SCAP_FAILURE;
	const metrics_v2 *stats = engine.get()->get_stats_v2(METRICS_V2_KERNEL_COUNTERS, &nstats, &rc);

	ASSERT_EQ(SCAP_SUCCESS, rc);
	ASSERT_NE(nullptr, stats);
	ASSERT_EQ(scap_gvisor::stats::MAX_GVISOR_COUNTERS_STATS, nstats);
	for(uint32_t i = 0; i < nstats; i++) {
		EXPECT_EQ(METRICS_V2_KERNEL_COUNTERS, stats[i].flags) << stats[i].name;
	}
}
