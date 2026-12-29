#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

#include "automation.h"
#include "mqtt_client.h"

#define STUB_MAX_PENDING_RESULTS 1024U

typedef struct stub_pending_result {
    request_t request;
    int succeeded;
    char reason[128];
    struct stub_pending_result *next;
} stub_pending_result_t;

static pthread_mutex_t stub_pending_mutex = PTHREAD_MUTEX_INITIALIZER;
static stub_pending_result_t *stub_pending_head;
static stub_pending_result_t *stub_pending_tail;
static size_t stub_pending_count;

static void
stub_clear_pending_results(void) {
    pthread_mutex_lock(&stub_pending_mutex);
    stub_pending_result_t *current = stub_pending_head;
    while (current != NULL) {
        stub_pending_result_t *next = current->next;
        free(current);
        current = next;
    }
    stub_pending_head = NULL;
    stub_pending_tail = NULL;
    stub_pending_count = 0;
    pthread_mutex_unlock(&stub_pending_mutex);
}

static int
stub_publish_result(const request_t *request,
                    int succeeded,
                    const char *reason) {
    int publish_rc = succeeded ? mqtt_reply_request_ok(request)
                               : mqtt_reply_request_error(request, reason);
    if (!mqtt_client_publish_retryable(publish_rc)) {
        return 0;
    }
    mqtt_client_set_connected(false);
    mqtt_client_request_reconnect();
    return 1;
}

static void
stub_push_pending(stub_pending_result_t *pending, int front) {
    pthread_mutex_lock(&stub_pending_mutex);
    if (stub_pending_count >= STUB_MAX_PENDING_RESULTS) {
        pthread_mutex_unlock(&stub_pending_mutex);
        free(pending);
        return;
    }
    if (front) {
        pending->next = stub_pending_head;
        stub_pending_head = pending;
        if (stub_pending_tail == NULL) {
            stub_pending_tail = pending;
        }
    } else {
        pending->next = NULL;
        if (stub_pending_tail == NULL) {
            stub_pending_head = pending;
        } else {
            stub_pending_tail->next = pending;
        }
        stub_pending_tail = pending;
    }
    stub_pending_count++;
    pthread_mutex_unlock(&stub_pending_mutex);
}

static void
stub_enqueue_result(const request_t *request,
                    int succeeded,
                    const char *reason) {
    stub_pending_result_t *pending = calloc(1, sizeof(*pending));
    if (pending == NULL) {
        return;
    }
    pending->request = *request;
    pending->succeeded = succeeded;
    if (reason != NULL) {
        snprintf(pending->reason, sizeof(pending->reason), "%s", reason);
    }
    stub_push_pending(pending, 0);
}

int
automation_init(const char *script_path) {
    stub_clear_pending_results();
    if (script_path != NULL && script_path[0] != '\0') {
        fprintf(stderr,
                "Lua automation is disabled; rebuild with --enable-lua to use "
                "a script\n");
        return -1;
    }
    return 0;
}

void
automation_set_config(const config_t *config) {
    (void)config;
}

void
automation_shutdown(void) {
    stub_clear_pending_results();
}

int
automation_emit_gateway_started(void) {
    return 0;
}

int
automation_emit_gateway_stopping(void) {
    return 0;
}

int
automation_emit_mqtt_connected(void) {
    return 0;
}

int
automation_emit_mqtt_disconnected(const char *reason) {
    (void)reason;
    return 0;
}

int
automation_emit_request_accepted(const request_t *request) {
    (void)request;
    return 0;
}

int
automation_emit_request_rejected(unsigned long long cookie, int error) {
    (void)cookie;
    (void)error;
    return 0;
}

int
automation_intercept_request(const config_t *config,
                             request_t *request,
                             char *reason,
                             size_t reason_size) {
    (void)config;
    (void)request;
    (void)reason;
    (void)reason_size;
    return 0;
}

int
automation_transform_response(request_t *request) {
    (void)request;
    return 0;
}

void
automation_queue_modbus_result(const request_t *request,
                               int succeeded,
                               const char *reason) {
    if (request == NULL || request->internal) {
        return;
    }
    if (mqtt_client_is_connected() &&
        !stub_publish_result(request, succeeded, reason)) {
        return;
    }
    // The connection dropped between the readiness check and publish; retain
    // the result for main-loop redelivery after reconnect.
    stub_enqueue_result(request, succeeded, reason);
}

static int
stub_dispatch_pending(int allow_shutdown) {
    if (!mqtt_client_is_connected() ||
        (!allow_shutdown && request_is_shutting_down())) {
        return 0;
    }
    for (;;) {
        pthread_mutex_lock(&stub_pending_mutex);
        stub_pending_result_t *pending = stub_pending_head;
        if (pending != NULL) {
            stub_pending_head = pending->next;
            if (stub_pending_head == NULL) {
                stub_pending_tail = NULL;
            }
            stub_pending_count--;
        }
        pthread_mutex_unlock(&stub_pending_mutex);
        if (pending == NULL) {
            break;
        }
        if (!mqtt_client_is_connected()) {
            // Requeue at the front if the connection dropped mid-drain.
            stub_push_pending(pending, 1);
            break;
        }
        if (stub_publish_result(&pending->request,
                                pending->succeeded,
                                pending->reason[0] != '\0' ? pending->reason
                                                           : NULL)) {
            stub_push_pending(pending, 1);
            break;
        }
        free(pending);
    }
    return 0;
}

int
automation_dispatch_pending(void) {
    return stub_dispatch_pending(0);
}

int
automation_dispatch_shutdown(void) {
    return stub_dispatch_pending(1);
}

int
automation_emit_timer(void) {
    return 0;
}
