/*
 *  unit.c - general utilites for unit testing
 *
 *  part of TAYGA <https://github.com/apalrd/tayga>
 *  Copyright (C) 2025  Andrew Palardy <andrew@apalrd.net>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 */
#include <stdarg.h>
#include <stdio.h>
#include <setjmp.h>
#include <string.h>
#include <time.h>
#include "tayga.h"

/* Global vars */
time_t now;

/* Overall test status (1 on failure, 0 on pass) */
int test_stat = 0;
int print_fail_only = 0;
int at_end = 0;

/* Capture slog to the output */
int has_slogged = 0;
int print_slog = 0;
void slog_impl(int priority, const char *file, const char *line, const char *func, const char *format, ...)
{
    (void)file;
    (void)line;
    (void)func;
    //Observe that slog was called
    has_slogged++;
    //Optionally, print it to the log
    if(print_slog) {
        va_list ap;

        va_start(ap, format);
            vprintf(format, ap);
        va_end(ap);
    }
}

/* Capture exit events */
void _exit(int status);
void exit(int status) {
    /* Expected end, deal with it */
    if(at_end) {
        fflush(NULL);
        _exit(0);
    }
    /* oh no, bad things have happened here */
    printf("FAIL: UNEXPECTED CALL TO EXIT\n");
    fflush(stdout);
    _exit(1);
}

/* Expect for long ints */
void expectl(long a, long b, const char *res) {
    if(a != b) {
        printf("FAIL: %s (%ld != %ld)\n",res,a,b);
        test_stat = 1;
    } else {
        if(!print_fail_only) printf("PASS: %s\n",res);
    }
}

/* Expect for strings */
void expects(const char * a, const char * b, int n, const char * res) {
    if(a == NULL && b == NULL) {
        /* Both strings are null */
        if(!print_fail_only) printf("PASS: %s (both null)\n",res);
    } else if(a == NULL) {
        /* Only one string is null */
        printf("FAIL: %s (a null)\n",res);
        test_stat = 1;
    } else if(b == NULL) {
        /* Only one string is null */
        printf("FAIL: %s (b null)\n",res);
        test_stat = 1;
    } else if(a[0] == 0 && b[0] == 0) {
        /* Both are empty */
        if(!print_fail_only) printf("PASS: %s (both empty)\n",res);
    } else if(strncmp(a,b,n)) {
        /* Both do not compare to each other */
        printf("FAIL: %s (%s != %s)\n",res,a,b);
        test_stat = 1;
    } else if(!print_fail_only) printf("PASS: %s (both equal)\n",res);
}

/* Generic expect for booleans */
void expect(int check,const char *res) {
    if(check) {
        if(!print_fail_only) printf("PASS: %s\n",res);
    }
    else {
        printf("FAIL: %s\n",res);
        test_stat = -1;
    }
}

/* Final test status */
int overall() {
    at_end = 1;
    if(test_stat) {
        printf("OVERALL FAIL\n");
        return 1;
    }
    printf("OVERALL PASS\n");
    return 0;
}


/* Function to free any existing memory to avoid memory leaks */
void test_reset(void) {
    struct list_head *entry, *tmp;
    struct map4 *map4;
    struct map6 *map6;
    struct map_static *s;
    struct map_dynamic *d;
    struct tun_ip4 *tun_ip4_entry;
    struct tun_ip6 *tun_ip6_entry;
    
    /* Free map6_list entries */
    list_for_each_safe(entry, tmp, &gcfg.map6_list) {
        map6 = list_entry(entry, struct map6, list);
        list_del(&map6->list);
        //Do not free, this will cause a use-after-free when we traverse the ipv4 list
    }

    /* Free map4_list entries */
    list_for_each_safe(entry, tmp, &gcfg.map4_list) {
        map4 = list_entry(entry, struct map4, list);
        list_del(&map4->list);
        //Get parent entry and free it
        switch (map4->type) {
        case MAP_TYPE_STATIC:
        case MAP_TYPE_RFC6052:
            s = container_of(map4, struct map_static, map4);
            free(s);
            break;
        case MAP_TYPE_DYNAMIC_HOST:
            d = container_of(map4, struct map_dynamic, map4);
            free(d);
            break;
        /* DYNAMIC_POOL will be cleaned up later */
        }

    }
    
    /* Free tun_ip4_list entries */
    list_for_each_safe(entry, tmp, &gcfg.tun_ip4_list) {
        tun_ip4_entry = list_entry(entry, struct tun_ip4, list);
        list_del(&tun_ip4_entry->list);
        free(tun_ip4_entry);
    }
    
    /* Free tun_ip6_list entries */
    list_for_each_safe(entry, tmp, &gcfg.tun_ip6_list) {
        tun_ip6_entry = list_entry(entry, struct tun_ip6, list);
        list_del(&tun_ip6_entry->list);
        free(tun_ip6_entry);
    }
    
    /* Free tun_rt4_list entries */
    list_for_each_safe(entry, tmp, &gcfg.tun_rt4_list) {
        tun_ip4_entry = list_entry(entry, struct tun_ip4, list);
        list_del(&tun_ip4_entry->list);
        free(tun_ip4_entry);
    }
    
    /* Free tun_rt6_list entries */
    list_for_each_safe(entry, tmp, &gcfg.tun_rt6_list) {
        tun_ip6_entry = list_entry(entry, struct tun_ip6, list);
        list_del(&tun_ip6_entry->list);
        free(tun_ip6_entry);
    }
    
    /* Free dynamic_pool if it exists - pool entries cleared by map4/map6 already */
    if (gcfg.dynamic_pool) {
        /* Clear dynamic pool */
        free(gcfg.dynamic_pool);
        gcfg.dynamic_pool = NULL;
    }
    
    /* Free hash tables if they exist */
    if (gcfg.hash_table4) {
        free(gcfg.hash_table4);
        gcfg.hash_table4 = NULL;
    }
    if (gcfg.hash_table6) {
        free(gcfg.hash_table6);
        gcfg.hash_table6 = NULL;
    }

    /* Free the whole cache region */
    if(gcfg.cache_pool_begin) {
        free(gcfg.cache_pool_begin);
        gcfg.cache_pool_begin = NULL;
    }
    /* Clear the lists to their initial state */
    INIT_LIST_HEAD(&gcfg.map4_list);
    INIT_LIST_HEAD(&gcfg.map6_list);
    INIT_LIST_HEAD(&gcfg.tun_ip4_list);
    INIT_LIST_HEAD(&gcfg.tun_ip6_list);
    INIT_LIST_HEAD(&gcfg.tun_rt4_list);
    INIT_LIST_HEAD(&gcfg.tun_rt6_list);
    INIT_LIST_HEAD(&gcfg.cache_pool);
    INIT_LIST_HEAD(&gcfg.cache_active);
}
