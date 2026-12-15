/*
 * Author: Joshua Brindle <jbrindle@tresys.com>
 * Author: Chris PeBenito <cpebenito@tresys.com>
 *
 * Copyright (C) 2006 Tresys Technology, LLC
 *
 *  This library is free software; you can redistribute it and/or
 *  modify it under the terms of the GNU Lesser General Public
 *  License as published by the Free Software Foundation; either
 *  version 2.1 of the License, or (at your option) any later version.
 *
 *  This library is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 *  Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public
 *  License along with this library; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA  02110-1301  USA
 */

#ifndef __TEST_EXPANDER_USER_H__
#define __TEST_EXPANDER_USER_H__

void test_expander_user_mapping(void);
void test_user_modify_failure_keeps_user(void);
void test_user_modify_updates_role_cache(void);
void test_user_modify_category_not_in_level(void);
void test_user_modify_level_outside_range(void);
void test_user_modify_keeps_bounds(void);
void test_user_modify_kernel_not_declared(void);
void test_user_modify_add_is_all_or_nothing(void);
void test_user_modify_category_gap(void);
void test_user_modify_declares_user(void);
void test_user_modify_module(void);
void test_user_required_only(void);

#endif
