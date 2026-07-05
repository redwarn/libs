// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2023 The Falco Authors.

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

#include <sys/wait.h>
#include <sys/poll.h>
#include <signal.h>
#include <fcntl.h>
#include <unistd.h>
#include <string>
#include <sstream>
#include <cstring>
#include <cerrno>
#include <chrono>

#include <libscap/engine/gvisor/gvisor.h>

namespace scap_gvisor {

namespace runsc {

namespace {

constexpr std::chrono::seconds runsc_timeout = std::chrono::seconds(30);

void split_lines(const std::string &input, std::vector<std::string> &output) {
	std::stringstream ss(input);
	std::string line;

	while(std::getline(ss, line)) {
		output.emplace_back(line);
	}
}

void set_nonblock(int fd) {
	int flags = fcntl(fd, F_GETFL, 0);
	if(flags >= 0) {
		fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	}
}

void read_available(int fd, std::string &output, bool &open) {
	char buf[4096];

	while(true) {
		ssize_t len = read(fd, buf, sizeof(buf));
		if(len > 0) {
			output.append(buf, static_cast<size_t>(len));
			continue;
		}

		if(len == 0) {
			close(fd);
			open = false;
			return;
		}

		if(errno == EINTR) {
			continue;
		}

		if(errno == EAGAIN || errno == EWOULDBLOCK) {
			return;
		}

		close(fd);
		open = false;
		return;
	}
}

void close_if_valid(int fd) {
	if(fd >= 0) {
		close(fd);
	}
}

}  // namespace

result runsc(char *argv[]) {
	result res;
	int stdout_pipe[2] = {-1, -1};
	int stderr_pipe[2] = {-1, -1};

	if(pipe(stdout_pipe) != 0 || pipe(stderr_pipe) != 0) {
		res.error = errno;
		res.error_message = strerror(errno);
		close_if_valid(stdout_pipe[0]);
		close_if_valid(stdout_pipe[1]);
		close_if_valid(stderr_pipe[0]);
		close_if_valid(stderr_pipe[1]);
		return res;
	}

	pid_t pid = fork();
	if(pid > 0) {
		close(stdout_pipe[1]);
		close(stderr_pipe[1]);
		set_nonblock(stdout_pipe[0]);
		set_nonblock(stderr_pipe[0]);

		bool stdout_open = true;
		bool stderr_open = true;
		bool child_exited = false;
		int status = 0;
		std::string stdout_data;
		std::string stderr_data;
		auto deadline = std::chrono::steady_clock::now() + runsc_timeout;

		while(stdout_open || stderr_open || !child_exited) {
			if(!child_exited) {
				pid_t wait_res = waitpid(pid, &status, WNOHANG);
				if(wait_res == pid) {
					child_exited = true;
				} else if(wait_res < 0 && errno != EINTR) {
					child_exited = true;
					res.error = errno;
					res.error_message = strerror(errno);
				}
			}

			if(!child_exited && std::chrono::steady_clock::now() > deadline) {
				kill(pid, SIGKILL);
				waitpid(pid, &status, 0);
				child_exited = true;
				res.error = ETIMEDOUT;
				res.error_message = "runsc command timed out";
			}

			struct pollfd fds[2];
			nfds_t nfds = 0;
			if(stdout_open) {
				fds[nfds].fd = stdout_pipe[0];
				fds[nfds].events = POLLIN | POLLHUP | POLLERR;
				fds[nfds].revents = 0;
				nfds++;
			}
			if(stderr_open) {
				fds[nfds].fd = stderr_pipe[0];
				fds[nfds].events = POLLIN | POLLHUP | POLLERR;
				fds[nfds].revents = 0;
				nfds++;
			}

			if(nfds == 0) {
				usleep(10000);
				continue;
			}

			int poll_res = poll(fds, nfds, 100);
			if(poll_res < 0) {
				if(errno == EINTR) {
					continue;
				}
				res.error = errno;
				res.error_message = strerror(errno);
				if(!child_exited) {
					kill(pid, SIGKILL);
					waitpid(pid, &status, 0);
					child_exited = true;
				}
				break;
			}

			nfds_t idx = 0;
			if(stdout_open) {
				if(fds[idx].revents != 0) {
					read_available(stdout_pipe[0], stdout_data, stdout_open);
				}
				idx++;
			}
			if(stderr_open) {
				if(fds[idx].revents != 0) {
					read_available(stderr_pipe[0], stderr_data, stderr_open);
				}
			}
		}

		if(stdout_open) {
			close(stdout_pipe[0]);
		}
		if(stderr_open) {
			close(stderr_pipe[0]);
		}

		split_lines(stdout_data, res.output);
		if(!stderr_data.empty()) {
			if(!res.error_message.empty()) {
				res.error_message += ": ";
				res.error_message += stderr_data;
			} else {
				res.error_message = stderr_data;
			}
		}

		if(res.error == 0) {
			if(WIFEXITED(status)) {
				res.error = WEXITSTATUS(status);
			} else if(WIFSIGNALED(status)) {
				res.error = 128 + WTERMSIG(status);
			} else {
				res.error = status;
			}
		}
	} else if(pid == 0) {
		close(stdout_pipe[0]);
		close(stderr_pipe[0]);
		dup2(stdout_pipe[1], STDOUT_FILENO);
		dup2(stderr_pipe[1], STDERR_FILENO);
		close(stdout_pipe[1]);
		close(stderr_pipe[1]);
		execvp("runsc", argv);
		perror("execvp runsc");
		_exit(127);
	} else {
		res.error = errno;
		res.error_message = strerror(errno);
		close_if_valid(stdout_pipe[0]);
		close_if_valid(stdout_pipe[1]);
		close_if_valid(stderr_pipe[0]);
		close_if_valid(stderr_pipe[1]);
	}

	return res;
}

result version() {
	const char *argv[] = {"runsc", "--version", NULL};

	return runsc((char **)argv);
}

result list(const std::string &root_path) {
	result res;
	std::vector<std::string> running_sandboxes;

	const char *argv[] = {"runsc", "--root", root_path.c_str(), "list", "-sandbox", NULL};

	res = runsc((char **)argv);
	if(res.error) {
		return res;
	}

	for(const auto &line : res.output) {
		if(line.find("running") != std::string::npos) {
			std::string sandbox = line.substr(0, line.find_first_of(" ", 0));
			running_sandboxes.emplace_back(sandbox);
		}
	}

	res.output = running_sandboxes;
	return res;
}

result trace_create(const std::string &root_path,
                    const std::string &trace_session_path,
                    const std::string &sandbox_id,
                    bool force) {
	const char *argv[] = {"runsc",
	                      "--root",
	                      root_path.c_str(),
	                      "trace",
	                      "create",
	                      force ? "--force" : "",
	                      "--config",
	                      trace_session_path.c_str(),
	                      sandbox_id.c_str(),
	                      NULL};

	return runsc((char **)argv);
}

result trace_delete(const std::string &root_path,
                    const std::string &session_name,
                    const std::string &sandbox_id) {
	const char *argv[] = {"runsc",
	                      "--root",
	                      root_path.c_str(),
	                      "trace",
	                      "delete",
	                      "--name",
	                      session_name.c_str(),
	                      sandbox_id.c_str(),
	                      NULL};

	return runsc((char **)argv);
}

result trace_procfs(const std::string &root_path, const std::string &sandbox_id) {
	const char *argv[] = {
	        "runsc",
	        "--root",
	        root_path.c_str(),
	        "trace",
	        "procfs",
	        sandbox_id.c_str(),
	        NULL,
	};

	return runsc((char **)argv);
}

}  // namespace runsc

}  // namespace scap_gvisor
