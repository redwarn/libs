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
#include <libscap/engine/gvisor/gvisor.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {

class scoped_path {
public:
	explicit scoped_path(const std::string& prefix): m_old_path(getenv("PATH") ? getenv("PATH") : "") {
		std::string new_path = prefix + ":" + m_old_path;
		setenv("PATH", new_path.c_str(), 1);
	}

	~scoped_path() { setenv("PATH", m_old_path.c_str(), 1); }

private:
	std::string m_old_path;
};

class fake_runsc {
public:
	explicit fake_runsc(const std::string& script_body) {
		char dir_template[] = "/tmp/falco-runsc-test-XXXXXX";
		char* dir = mkdtemp(dir_template);
		if(dir == nullptr) {
			return;
		}

		m_dir = dir;
		m_path = m_dir + "/runsc";
		std::ofstream script(m_path);
		script << "#!/bin/sh\n";
		script << script_body;
		script.close();
		chmod(m_path.c_str(), 0755);
	}

	~fake_runsc() {
		if(!m_path.empty()) {
			std::remove(m_path.c_str());
		}
		if(!m_dir.empty()) {
			rmdir(m_dir.c_str());
		}
	}

	const std::string& dir() const { return m_dir; }

private:
	std::string m_dir;
	std::string m_path;
};

}  // namespace

TEST(gvisor_runsc, list_returns_running_sandboxes_and_keeps_stderr) {
	fake_runsc runsc(
	        "echo 'loading sandbox: ID {\"stale\" \"abc\"} does not belong to a sandbox' >&2\n"
	        "echo 'sandbox-one 123 running /bundle 2026-07-05T00:00:00Z'\n"
	        "echo 'sandbox-two 456 stopped /bundle 2026-07-05T00:00:00Z'\n");
	ASSERT_FALSE(runsc.dir().empty());
	scoped_path path(runsc.dir());

	scap_gvisor::runsc::result res = scap_gvisor::runsc::list("/tmp/root");

	EXPECT_EQ(0, res.error);
	ASSERT_EQ(1, res.output.size());
	EXPECT_EQ("sandbox-one", res.output[0]);
	EXPECT_NE(std::string::npos, res.error_message.find("does not belong to a sandbox"));
}

TEST(gvisor_runsc, list_requests_sandboxes_only) {
	fake_runsc runsc(
	        "if [ \"$3\" != 'list' ] || [ \"$4\" != '-sandbox' ]; then\n"
	        "  echo \"unexpected args: $*\" >&2\n"
	        "  exit 2\n"
	        "fi\n"
	        "echo 'sandbox-one 123 running /bundle 2026-07-05T00:00:00Z'\n");
	ASSERT_FALSE(runsc.dir().empty());
	scoped_path path(runsc.dir());

	scap_gvisor::runsc::result res = scap_gvisor::runsc::list("/tmp/root");

	EXPECT_EQ(0, res.error);
	ASSERT_EQ(1, res.output.size());
	EXPECT_EQ("sandbox-one", res.output[0]);
}

TEST(gvisor_runsc, list_captures_stderr_on_failure) {
	fake_runsc runsc("echo 'runsc list failed for stale sandbox' >&2\nexit 42\n");
	ASSERT_FALSE(runsc.dir().empty());
	scoped_path path(runsc.dir());

	scap_gvisor::runsc::result res = scap_gvisor::runsc::list("/tmp/root");

	EXPECT_EQ(42, res.error);
	EXPECT_NE(std::string::npos, res.error_message.find("stale sandbox"));
}

TEST(gvisor_runsc, list_handles_output_larger_than_pipe_capacity) {
	fake_runsc runsc(
	        "i=0\n"
	        "while [ \"$i\" -lt 2000 ]; do\n"
	        "  printf 'sandbox-%04d 123 running /bundle 2026-07-05T00:00:00Z owner\\n' \"$i\"\n"
	        "  i=$((i + 1))\n"
	        "done\n");
	ASSERT_FALSE(runsc.dir().empty());
	scoped_path path(runsc.dir());

	scap_gvisor::runsc::result res = scap_gvisor::runsc::list("/tmp/root");

	EXPECT_EQ(0, res.error);
	ASSERT_EQ(2000, res.output.size());
	EXPECT_EQ("sandbox-0000", res.output.front());
	EXPECT_EQ("sandbox-1999", res.output.back());
}
