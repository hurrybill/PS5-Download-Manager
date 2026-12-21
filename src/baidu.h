#ifndef BAIDU_H
#define BAIDU_H

#include "json.h"

/* Handles the dashboard's asynchronous Baidu login, share browsing and queue requests. */
int baidu_handle(const char *action, const char *body, int local, jb_t *reply, char *error, size_t capacity);

/* Prevents in-flight metadata requests from adding downloads during shutdown. */
void baidu_stop(void);

#endif
