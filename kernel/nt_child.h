/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _GLASSBONE_NT_CHILD_H
#define _GLASSBONE_NT_CHILD_H

struct gb_child_session;
struct gb_handle_op;
struct file;

void gb_child_session_get(struct gb_child_session *session);
void gb_child_session_put(struct gb_child_session *session);
struct file *gb_child_prepare(struct gb_handle_op *op);
void gb_child_adopt(struct gb_handle_op *op);
void gb_child_finish(struct gb_handle_op *op);

#endif
