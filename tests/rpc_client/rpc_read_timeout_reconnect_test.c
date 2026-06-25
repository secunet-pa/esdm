#define _GNU_SOURCE

#ifndef ESDM_TESTMODE
#error "rpc_read_timeout_reconnect_test requires ESDM_TESTMODE"
#endif

#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "conv_be_le.h"
#include "esdm_rpc_client.h"
#include "esdm_rpc_protocol.h"
#include "esdm_rpc_service.h"
#include "unpriv_access.pb-c.h"

#define TEST_SOCKET_PATH ESDM_RPC_UNPRIV_SOCKET
#define FIRST_REPLY_BYTE 0x11
#define RETRY_REPLY_BYTE 0x22
#define SECOND_CALL_REPLY_BYTE 0x33
#define TEST_REPLY_LEN 4
#define SERVER_DELAY_SEC 1

static int read_request(int fd, uint32_t *method_index, uint32_t *request_id)
{
	uint8_t buf[ESDM_RPC_MAX_MSG_SIZE];
	struct esdm_rpc_proto_cs_header *header;
	ssize_t ret;

	ret = read(fd, buf, sizeof(buf));
	if (ret <= 0)
		return (ret < 0) ? -errno : 0;

	if (ret < (ssize_t)sizeof(*header))
		return -EPROTO;

	header = (struct esdm_rpc_proto_cs_header *)buf;
	*method_index = le_bswap32(header->method_index);
	*request_id = le_bswap32(header->request_id);

	return 1;
}

static int send_response(int fd, uint32_t method_index, uint32_t request_id,
			 const uint8_t *reply, size_t reply_len, int full_method)
{
	uint8_t buf[ESDM_RPC_MAX_MSG_SIZE];
	struct esdm_rpc_proto_sc_header *header =
		(struct esdm_rpc_proto_sc_header *)buf;
	ProtobufCMessage *msg;
	size_t msg_len;
	ssize_t written;

	if (full_method) {
		GetRandomBytesFullResponse response =
			GET_RANDOM_BYTES_FULL_RESPONSE__INIT;

		response.ret = (int64_t)reply_len;
		response.randval.data = (uint8_t *)reply;
		response.randval.len = reply_len;
		msg = &response.base;
		msg_len = protobuf_c_message_get_packed_size(msg);
		protobuf_c_message_pack(msg,
					buf + sizeof(struct esdm_rpc_proto_sc_header));
	} else {
		GetRandomBytesResponse response = GET_RANDOM_BYTES_RESPONSE__INIT;

		response.ret = (int64_t)reply_len;
		response.randval.data = (uint8_t *)reply;
		response.randval.len = reply_len;
		msg = &response.base;
		msg_len = protobuf_c_message_get_packed_size(msg);
		protobuf_c_message_pack(msg,
					buf + sizeof(struct esdm_rpc_proto_sc_header));
	}

	header->status_code = le_bswap32(PROTOBUF_C_RPC_STATUS_CODE_SUCCESS);
	header->method_index = le_bswap32(method_index);
	header->message_length = le_bswap32((uint32_t)msg_len);
	header->request_id = le_bswap32(request_id);

	written = send(fd, buf, sizeof(*header) + msg_len, MSG_NOSIGNAL);
	if (written < 0)
		return -errno;
	if (written != (ssize_t)(sizeof(*header) + msg_len))
		return -EIO;

	return 0;
}

static int bind_test_socket(void)
{
	struct sockaddr_un addr;
	int fd;

	unlink(TEST_SOCKET_PATH);

	fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -errno;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	if (strlen(TEST_SOCKET_PATH) >= sizeof(addr.sun_path)) {
		close(fd);
		return -ENAMETOOLONG;
	}
	memcpy(addr.sun_path, TEST_SOCKET_PATH, strlen(TEST_SOCKET_PATH));

	if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		int errsv = errno;

		close(fd);
		unlink(TEST_SOCKET_PATH);
		return -errsv;
	}

	if (listen(fd, 2) < 0) {
		int errsv = errno;

		close(fd);
		unlink(TEST_SOCKET_PATH);
		return -errsv;
	}

	return fd;
}

static int signal_ready(int fd)
{
	uint8_t ready = 1;
	ssize_t ret;

	do {
		ret = write(fd, &ready, sizeof(ready));
	} while (ret < 0 && errno == EINTR);

	return (ret == (ssize_t)sizeof(ready)) ? 0 : -EIO;
}

static int wait_for_server_ready(int fd)
{
	uint8_t ready = 0;
	ssize_t ret;

	do {
		ret = read(fd, &ready, sizeof(ready));
	} while (ret < 0 && errno == EINTR);

	return (ret == (ssize_t)sizeof(ready) && ready == 1) ? 0 : -EIO;
}

static int run_fake_server(int ready_fd)
{
	static const uint8_t first_reply[TEST_REPLY_LEN] = {
		FIRST_REPLY_BYTE,
		FIRST_REPLY_BYTE,
		FIRST_REPLY_BYTE,
		FIRST_REPLY_BYTE,
	};
	static const uint8_t retry_reply[TEST_REPLY_LEN] = {
		RETRY_REPLY_BYTE,
		RETRY_REPLY_BYTE,
		RETRY_REPLY_BYTE,
		RETRY_REPLY_BYTE,
	};
	static const uint8_t second_call_reply[TEST_REPLY_LEN] = {
		SECOND_CALL_REPLY_BYTE,
		SECOND_CALL_REPLY_BYTE,
		SECOND_CALL_REPLY_BYTE,
		SECOND_CALL_REPLY_BYTE,
	};
	struct timespec delay = { .tv_sec = SERVER_DELAY_SEC, .tv_nsec = 0 };
	uint32_t method_index = 0, request_id = 0;
	int listen_fd, conn_fd, ret;
	int read_ret;

	signal(SIGPIPE, SIG_IGN);

	listen_fd = bind_test_socket();
	if (listen_fd < 0)
		return -listen_fd;
	ret = signal_ready(ready_fd);
	close(ready_fd);
	if (ret)
		goto out;

	conn_fd = accept(listen_fd, NULL, NULL);
	if (conn_fd < 0) {
		ret = -errno;
		goto out;
	}

	read_ret = read_request(conn_fd, &method_index, &request_id);
	if (read_ret <= 0 || method_index != 3) {
		ret = (read_ret < 0) ? read_ret : -EPROTO;
		goto out_conn;
	}

	nanosleep(&delay, NULL);
	(void)send_response(conn_fd, method_index, request_id, first_reply,
			    sizeof(first_reply), 1);

	read_ret = read_request(conn_fd, &method_index, &request_id);
	if (read_ret <= 0) {
		close(conn_fd);
		conn_fd = accept(listen_fd, NULL, NULL);
		if (conn_fd < 0) {
			ret = -errno;
			goto out;
		}

		read_ret = read_request(conn_fd, &method_index, &request_id);
	}
	if (read_ret <= 0 || method_index != 3) {
		ret = (read_ret < 0) ? read_ret : -EPROTO;
		goto out_conn;
	}

	ret = send_response(conn_fd, method_index, request_id, retry_reply,
			    sizeof(retry_reply), 1);
	if (ret)
		goto out_conn;

	read_ret = read_request(conn_fd, &method_index, &request_id);
	if (read_ret <= 0 || method_index != 5) {
		ret = (read_ret < 0) ? read_ret : -EPROTO;
		goto out_conn;
	}

	ret = send_response(conn_fd, method_index, request_id, second_call_reply,
			    sizeof(second_call_reply), 0);
	if (ret)
		goto out_conn;

	ret = 0;

out_conn:
	close(conn_fd);
out:
	close(listen_fd);
	unlink(TEST_SOCKET_PATH);
	return ret;
}

int main(int argc, char *argv[])
{
	static const uint8_t expected_retry_reply[TEST_REPLY_LEN] = {
		RETRY_REPLY_BYTE,
		RETRY_REPLY_BYTE,
		RETRY_REPLY_BYTE,
		RETRY_REPLY_BYTE,
	};
	static const uint8_t expected_second_reply[TEST_REPLY_LEN] = {
		SECOND_CALL_REPLY_BYTE,
		SECOND_CALL_REPLY_BYTE,
		SECOND_CALL_REPLY_BYTE,
		SECOND_CALL_REPLY_BYTE,
	};
	uint8_t buf[TEST_REPLY_LEN];
	pid_t pid;
	int status;
	int ready_pipe[2];
	int ret = 1;
	ssize_t rc;

	(void)argc;
	(void)argv;

	if (pipe(ready_pipe) < 0) {
		perror("pipe");
		return 1;
	}

	pid = fork();
	if (pid < 0) {
		perror("fork");
		close(ready_pipe[0]);
		close(ready_pipe[1]);
		return 1;
	}
	if (pid == 0) {
		close(ready_pipe[0]);
		return run_fake_server(ready_pipe[1]);
	}

	close(ready_pipe[1]);
	if (wait_for_server_ready(ready_pipe[0]) != 0) {
		printf("fake server did not become ready\n");
		close(ready_pipe[0]);
		kill(pid, SIGTERM);
		waitpid(pid, &status, 0);
		return 1;
	}
	close(ready_pipe[0]);

	esdm_rpcc_set_max_online_nodes(1);
	if (esdm_rpcc_init_unpriv_service(NULL) != 0) {
		printf("failed to initialize client service\n");
		goto out_wait;
	}

	memset(buf, 0, sizeof(buf));
	rc = esdm_rpcc_get_random_bytes_full(buf, sizeof(buf));
	if (rc != (ssize_t)sizeof(buf)) {
		printf("first call returned %zd\n", rc);
		goto out_client;
	}
	if (memcmp(buf, expected_retry_reply, sizeof(buf)) != 0) {
		printf("first call consumed stale response\n");
		goto out_client;
	}

	memset(buf, 0, sizeof(buf));
	rc = esdm_rpcc_get_random_bytes(buf, sizeof(buf));
	if (rc != (ssize_t)sizeof(buf)) {
		printf("second call returned %zd\n", rc);
		goto out_client;
	}
	if (memcmp(buf, expected_second_reply, sizeof(buf)) != 0) {
		printf("second call consumed stale queued response\n");
		goto out_client;
	}

	ret = 0;

out_client:
	esdm_rpcc_fini_unpriv_service();
out_wait:
	if (ret != 0)
		kill(pid, SIGTERM);
	waitpid(pid, &status, 0);
	if (ret == 0 && (!WIFEXITED(status) || WEXITSTATUS(status) != 0)) {
		printf("fake server exited unexpectedly\n");
		ret = 1;
	}

	return ret;
}
