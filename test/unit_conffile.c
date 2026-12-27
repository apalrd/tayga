/*
 *  unit_conffile.c - Unit test for conffile.c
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

#include "test/unit.h"
#include "tayga.h"

/* Test copy of gcfg */
static struct config tcfg;

/* Map4/Map6 lists as strings */
static char *tmap4[100] = {0};
static char *tmap6[100] = {0};

/* IP / Route lists as strings (IPv4 first) */
static char *tun_ip[100] = {0};
static char *tun_route[100] = {0};

/* assign_dynamic
 * required for addrmap.c to link
 * we need addrmap.c for this test
 * but do not need dyanmic
 */
struct map6 *assign_dynamic(const struct in6_addr *addr6) {
    return NULL;
}


/* Function to simulate getenv
 * set getenv_case to a nonzero number to change the return
 * Then verify that it is zero and has been read
 */
static int getenv_case = 0;
char * getenv(const char * var) {
    if(strcmp(var,"STATE_DIRECTORY")) return NULL;
    int temp = getenv_case;
    getenv_case = 0;
    switch(temp) {
    case 1: /* Correct value */
        return "/var/lib/tayga";
    case 2: /* relative path */
        return "var/lib/tayga";
    case 3: /* way too long */
        return  "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var"
        "/var/var/var/var/var/var/var/var/var/var/var/var/var/var/var";
    case 4: /* Multiple directories */
        return "/var/lib/tayga:/var/db/tayga";
    default:
        expect(0,"Unknown Getenv Call");
        return NULL;
    }

}


/* Function to compare tcfg to gcfg */
void test_config_compare(void) {
    /* Compare every field in the struct */
    expects(gcfg.tundev, tcfg.tundev, IFNAMSIZ, "tundev");
    expects(gcfg.data_dir, tcfg.data_dir, 512, "data_dir");
    expects(gcfg.map_file, tcfg.map_file, 512, "map_file");
    expectl(gcfg.local_addr4.s_addr, tcfg.local_addr4.s_addr, "local_addr4");
    expectl(gcfg.icmp_unmapped_src.s_addr, tcfg.icmp_unmapped_src.s_addr, "icmp_unmapped_src");
    expectl(gcfg.local_addr6.s6_addr32[0],tcfg.local_addr6.s6_addr32[0], "local_addr6[0]");
    expectl(gcfg.local_addr6.s6_addr32[1],tcfg.local_addr6.s6_addr32[1], "local_addr6[1]");
    expectl(gcfg.local_addr6.s6_addr32[2],tcfg.local_addr6.s6_addr32[2], "local_addr6[2]");
    expectl(gcfg.local_addr6.s6_addr32[3],tcfg.local_addr6.s6_addr32[3], "local_addr6[3]");
    expectl(gcfg.dyn_min_lease, tcfg.dyn_min_lease, "dyn_min_lease");
    expectl(gcfg.dyn_max_lease, tcfg.dyn_max_lease, "dyn_max_lease");
    expectl(gcfg.max_commit_delay, tcfg.max_commit_delay, "max_commit_delay");
    expectl(gcfg.hash_bits,tcfg.hash_bits, "hash_bits");
    expectl(gcfg.cache_size,tcfg.cache_size, "cache_size");
    expectl(gcfg.ipv6_offlink_mtu,tcfg.ipv6_offlink_mtu, "ipv6_offlink_mtu");
    expectl(gcfg.workers,tcfg.workers, "workers");
    expectl(gcfg.mtu,tcfg.mtu, "mtu");
    expectl(gcfg.wkpf_strict, tcfg.wkpf_strict, "wkpf_strict");
    expectl(gcfg.log_opts, tcfg.log_opts, "log_opts");
    expectl(gcfg.udp_cksum_mode, tcfg.udp_cksum_mode, "udp_cksum_mode");
    expectl(gcfg.flow_label_mode, tcfg.flow_label_mode, "flow_label_mode");
    expectl(gcfg.diffserv_4to6, tcfg.diffserv_4to6, "diffserv_4to6");
    expectl(gcfg.diffserv_6to4, tcfg.diffserv_6to4, "diffserv_6to4");
    expectl(gcfg.tun_up, tcfg.tun_up, "tun_up");
    expectl(gcfg.tun_backpressure, tcfg.tun_backpressure, "tun_backpressure");

    /* Pointers in gcfg which are not touched by conffile.c */
    expectl(gcfg.tun_fd, 0, "tun_fd");

    int count = 0, expect_count = 0;
	struct list_head *entry;
    char addrbuf[64], addrbuf2[64];
    char linebuf[512], namebuf[64];
    /* Iterate over map4 list and compare length */
	list_for_each(entry, &gcfg.map4_list) {
        count++;
    }
    for(expect_count = 0; tmap4[expect_count];expect_count++) ;
    expectl(count,expect_count,"map4 length");

    /* If the lengths are equal, compare contents */
    if(count == expect_count) {
        count = 0;
        /* Compare contents of lists as strings */
        list_for_each(entry, &gcfg.map4_list) {
            struct map4 *s4;
            sprintf(namebuf,"map4[%d]",count);
            s4 = list_entry(entry, struct map4, list);
            sprintf(linebuf,"%s/%d type %d mask %s",
                inet_ntop(AF_INET,&s4->addr,addrbuf,64),
                s4->prefix_len,s4->type,
                inet_ntop(AF_INET,&s4->mask,addrbuf2,64));
            expects(linebuf,tmap4[count],512,namebuf);
            count++;
        }
	}

    /* Iterate over map6 list and compare length */
    count = 0;
	list_for_each(entry, &gcfg.map6_list) {
        count++;
    }
    for(expect_count = 0; tmap6[expect_count];expect_count++) ;
    expectl(count,expect_count,"map6 length");

    /* If the lengths are equal, compare contents */
    if(count == expect_count) {
        count = 0;
        /* Compare contents of lists as strings */
        list_for_each(entry, &gcfg.map6_list) {
            struct map6 *s6;
            sprintf(namebuf,"map6[%d]",count);
            s6 = list_entry(entry, struct map6, list);
            sprintf(linebuf,"%s/%d type %d mask %s",
                inet_ntop(AF_INET6,&s6->addr,addrbuf,64),
                s6->prefix_len,s6->type,
                inet_ntop(AF_INET6,&s6->mask,addrbuf2,64));
            expects(linebuf,tmap6[count],512,namebuf);
            count++;
        }
	}


    /* Iterate over ip4 + ip6 list and compare length */
    count = 0;
	list_for_each(entry, &gcfg.tun_ip4_list) {
        count++;
    }
	list_for_each(entry, &gcfg.tun_ip6_list) {
        count++;
    }
    for(expect_count = 0; tun_ip[expect_count];expect_count++) ;
    expectl(count,expect_count,"tun_ip length");


    /* If the lengths are equal, compare contents */
    if(count == expect_count) {
        count = 0;
        /* Compare contents of ip4 list as strings */
        list_for_each(entry, &gcfg.tun_ip4_list) {
            struct tun_ip4 *ip4;
            sprintf(namebuf,"tun_ip[%d]",count);
            ip4 = list_entry(entry, struct tun_ip4, list);
            sprintf(linebuf,"%s/%d",
                inet_ntop(AF_INET,&ip4->addr,addrbuf,64),
                ip4->prefix_len);
            expects(linebuf,tun_ip[count],512,namebuf);
            count++;
        }

        /* Compare contents of ip6 list as strings */
        list_for_each(entry, &gcfg.tun_ip6_list) {
            struct tun_ip6 *ip6;
            sprintf(namebuf,"tun_ip[%d]",count);
            ip6 = list_entry(entry, struct tun_ip6, list);
            sprintf(linebuf,"%s/%d",
                inet_ntop(AF_INET6,&ip6->addr,addrbuf,64),
                ip6->prefix_len);
            expects(linebuf,tun_ip[count],512,namebuf);
            count++;
        }
    }

    /* Iterate over rt4 and rt6 lists and compare length */
    count = 0;
	list_for_each(entry, &gcfg.tun_rt4_list) {
        count++;
    }
	list_for_each(entry, &gcfg.tun_rt6_list) {
        count++;
    }
    for(expect_count = 0; tun_route[expect_count];expect_count++) ;
    expectl(count,expect_count,"tun_route length");

    /* If the lengths are equal, compare contents */
    if(count == expect_count) {
        count = 0;
        /* Compare contents of ip4 list as strings */
        list_for_each(entry, &gcfg.tun_rt4_list) {
            struct tun_ip4 *ip4;
            sprintf(namebuf,"tun_route[%d]",count);
            ip4 = list_entry(entry, struct tun_ip4, list);
            sprintf(linebuf,"%s/%d",
                inet_ntop(AF_INET,&ip4->addr,addrbuf,64),
                ip4->prefix_len);
            expects(linebuf,tun_route[count],512,namebuf);
            count++;
        }

        /* Compare contents of ip6 list as strings */
        list_for_each(entry, &gcfg.tun_rt6_list) {
            struct tun_ip6 *ip6;
            sprintf(namebuf,"tun_route[%d]",count);
            ip6 = list_entry(entry, struct tun_ip6, list);
            sprintf(linebuf,"%s/%d",
                inet_ntop(AF_INET6,&ip6->addr,addrbuf,64),
                ip6->prefix_len);
            expects(linebuf,tun_route[count],512,namebuf);
            count++;
        }
    }

    /* Structs */
    //expect(gcfg.map6_list == tcfg.map6_list, "map6_list");
    //expect(gcfg.map4_list == tcfg.map4_list, "map4_list");
    //expect(gcfg.dynamic_pool == tcfg.dynamic_pool, "dynamic_pool");
    //expect(gcfg.hash_table4 == tcfg.hash_table4, "hash_table4");
    //expect(gcfg.hash_table6 == tcfg.hash_table6, "hash_table6");

}

/**
 * @brief Test function config_init
 */
void test_config_init(void) {
    printf("TEST CASES FOR CONFIG INIT\n");
    /* Setup gcfg invalid */
    memset(&gcfg,0xbeefcafe,sizeof(struct config));

    /* Call config_init */
    config_init();

    /* Setup expected outputs */
    tcfg.dyn_min_lease = 7440;
    tcfg.dyn_max_lease = 1209600;
    tcfg.max_commit_delay = 302400;
    tcfg.hash_bits = 7;
    tcfg.cache_size = 1<<13;
    tcfg.wkpf_strict = 1;
    tcfg.workers = -1;
    tcfg.tun_up = 0;
    tcfg.tun_backpressure = 0;
    tcfg.diffserv_4to6 = DIFFSERV_COPY;
    tcfg.diffserv_6to4 = DIFFSERV_COPY;

    /* Make sure config is the size we expect
     * This ensures the test has been updated for new variables
     * Only run this test case on amd64, since struct packing is not
     * the same on all platforms
     */
#if defined(__amd64__) && defined(__linux__)
    if(!print_fail_only) printf("TEST CASE: config struct size\n");
    expectl(sizeof(struct config),2208,"sizeof");
#endif

    /* Compare to our initialized tcfg */
    if(!print_fail_only) printf("TEST CASE: config_init\n");
    test_config_compare();

    /* Clean config */
    test_reset();
}

void test_config_read(void) {
    FILE* fd;
    char * conffile;
    char * testcase;

    printf("TEST CASES FOR CONFIG READ\n");

    /* conf file does not exist */
    if(!print_fail_only) printf("TEST CASE: conffile does not exist\n");
    config_init();
    expect(config_read("empty.conf"),"Failed");
    test_reset();


    /* Example config */
    conffile = "tayga.conf.example";
    if(!print_fail_only) printf("TEST CASE: example conf file\n");
    config_init();
    expect(!config_read(conffile),"Passed");
    tcfg.wkpf_strict = 0;
    strcpy(tcfg.tundev,"nat64");
    tcfg.local_addr4.s_addr = htonl(0xc0a8ff01);
    /* Two map4 entries */
    tmap4[0] = "192.168.255.0/24 type 2 mask 255.255.255.0";
    tmap4[1] = "0.0.0.0/0 type 1 mask 0.0.0.0";
    tmap4[2] = 0;
    tmap6[0] = "2001:db8:1:ffff::/96 type 1 mask ffff:ffff:ffff:ffff:ffff:ffff::";
    tmap6[1] = 0;
    test_config_compare();
    test_reset();


    /* Test Case 1 - blank conf file */
    conffile = "unit_conffile.conf";
    if(!print_fail_only) printf("TEST CASE: blank conf file\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "#this file is empty\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(!config_read(conffile),"Passed");
    tcfg.data_dir[0] = 0;
    tcfg.tundev[0] = 0;
    tcfg.local_addr4.s_addr = 0;
    tcfg.wkpf_strict = 1;
    tmap4[0] = 0;
    tmap6[0] = 0;
    test_config_compare();
    test_reset();

    /* Test Case - duplicate tun devs */
    if(!print_fail_only) printf("TEST CASE: duplicate tun dev\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-device nat64\ntun-device clat";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - duplicate ipv4-addr's */
    if(!print_fail_only) printf("TEST CASE: duplicate ipv4-addr\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "ipv4-addr 192.168.255.1\nipv4-addr 192.168.255.2\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - ipv4-addr is not a v4-addr */
    if(!print_fail_only) printf("TEST CASE: invalid ipv4-addr\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "ipv4-addr hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - ipv4-addr is reserved */
    if(!print_fail_only) printf("TEST CASE: reserved v4-addr\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "ipv4-addr 127.0.1.1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - icmp-unmapped-src duplicate */
    if(!print_fail_only) printf("TEST CASE: duplicate icmp-unmapped-src\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "icmp-unmapped-src 192.0.2.1\nicmp-unmapped-src self\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - icmp-unmapped-src is not a v4-addr */
    if(!print_fail_only) printf("TEST CASE: invalid icmp-unmapped-src\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "icmp-unmapped-src hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - icmp-unmapped-src is a prefix / range */
    if(!print_fail_only) printf("TEST CASE: icmp-unmapped-src prefix\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "icmp-unmapped-src 192.0.2.0/24\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - icmp-unmapped-src is an IPv6 address */
    if(!print_fail_only) printf("TEST CASE: icmp-unmapped-src ipv6\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "icmp-unmapped-src 2001:db8::1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - icmp-unmapped-src is the 'self' magic value */
    if(!print_fail_only) printf("TEST CASE: icmp-unmapped-src reserved (magic value)\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "icmp-unmapped-src 255.255.255.255\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - icmp-unmapped-src other reserved addresses */
    const char *reserved[] = {"127.0.0.1", "0.0.0.1", "224.0.0.1", NULL};
    for (int i = 0; reserved[i]; i++) {
        char buf[64];
        if(!print_fail_only) printf("TEST CASE: icmp-unmapped-src reserved %s\n", reserved[i]);
        fd = fopen(conffile,"w");
        expect((long)fd,"fopen");
        if(!fd) return;
        snprintf(buf, sizeof(buf), "icmp-unmapped-src %s\n", reserved[i]);
        fwrite(buf,strlen(buf),1,fd);
        fclose(fd);

        config_init();
        expect(config_read(conffile),"Failed");
        test_reset();
    }

    /* Test Case - icmp-unmapped-src self (magic until validate) */
    if(!print_fail_only) printf("TEST CASE: icmp-unmapped-src self\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "icmp-unmapped-src SELF\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(!config_read(conffile),"Passed");
    expectl(gcfg.icmp_unmapped_src.s_addr, ICMP_UNMAPPED_SRC_SELF, "icmp_unmapped_src");
    test_reset();

    /* Test Case - ipv6-addr duplicate */
    if(!print_fail_only) printf("TEST CASE: duplicate ipv6-addr\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "ipv6-addr 2001:db8::1\nipv6-addr 2001:db8::2";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - invalid ipv6-addr */
    if(!print_fail_only) printf("TEST CASE: invalid ipv6-addr\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "ipv6-addr 2001:db8::hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - ipv4-6-addr reserved */
    if(!print_fail_only) printf("TEST CASE: reserved ipv6-addr\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "ipv6-addr fe80::1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - prefix has host bits set */
    if(!print_fail_only) printf("TEST CASE: prefix has host bits set\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::6/96\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - prefix reserved */
    if(!print_fail_only) printf("TEST CASE: prefix reserved\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix fe80::/96\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - prefix invalid length */
    if(!print_fail_only) printf("TEST CASE: prefix invalid length\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/95\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - prefix has no length */
    if(!print_fail_only) printf("TEST CASE: prefix has no length\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - prefix duplicate */
    if(!print_fail_only) printf("TEST CASE: prefix duplicate\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\nprefix 64:ff9b:1::/96";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - wkpf strict not a known string */
    if(!print_fail_only) printf("TEST CASE: wkpf invalid\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "wkpf-strict hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - udp cksum mode invalid */
    if(!print_fail_only) printf("TEST CASE: udp cksum mode invalid\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "udp-cksum-mode hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - flow label invalid */
    if(!print_fail_only) printf("TEST CASE: flow label invalid\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "flow-label 4tuple\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - flow label valid values (and case insensitive) */
    {
        static const struct {
            const char *conf;
            enum flow_label_mode mode;
        } fl_cases[] = {
            { "flow-label none\n",   FLOW_LABEL_NONE },
            { "flow-label 3tuple\n", FLOW_LABEL_3TUPLE },
            { "flow-label 5tuple\n", FLOW_LABEL_5TUPLE },
            { "flow-label 5TUPLE\n", FLOW_LABEL_5TUPLE },
            { "flow-label 5tuple\nflow-label none\n", FLOW_LABEL_NONE },
        };
        for (size_t i = 0; i < sizeof(fl_cases) / sizeof(fl_cases[0]); i++) {
            if(!print_fail_only) printf("TEST CASE: flow label %zu\n", i);
            fd = fopen(conffile,"w");
            expect((long)fd,"fopen");
            if(!fd) return;
            fwrite(fl_cases[i].conf,strlen(fl_cases[i].conf),1,fd);
            fclose(fd);

            config_init();
            expect(!config_read(conffile),"Passed");
            tcfg.wkpf_strict = 1;
            tcfg.flow_label_mode = fl_cases[i].mode;
            test_config_compare();
            tcfg.flow_label_mode = FLOW_LABEL_NONE;
            test_reset();
        }
    }

    /* Test Case - diffserv invalid values */
    {
        static const char *ds_invalid[] = {
            "diffserv-4to6 64\n",
            "diffserv-6to4 64\n",
            "diffserv-4to6 -1\n",
            "diffserv-6to4 +5\n",
            "diffserv-4to6 0x2e\n",
            "diffserv-6to4 46a\n",
            "diffserv-4to6 99999999999999999999\n",
            "diffserv-6to4 cpy\n",
            "diffserv-4to6 copyy\n",
            "diffserv-6to4 \"\"\n",
        };
        for (size_t i = 0; i < sizeof(ds_invalid) / sizeof(ds_invalid[0]); i++) {
            if(!print_fail_only) printf("TEST CASE: diffserv invalid %zu\n", i);
            fd = fopen(conffile,"w");
            expect((long)fd,"fopen");
            if(!fd) return;
            fwrite(ds_invalid[i],strlen(ds_invalid[i]),1,fd);
            fclose(fd);

            config_init();
            expect(config_read(conffile),"Failed");
            test_reset();
        }
    }

    /* Test Case - diffserv missing argument */
    if(!print_fail_only) printf("TEST CASE: diffserv missing argument\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "diffserv-4to6\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - diffserv valid values (and case insensitive copy) */
    {
        static const struct {
            const char *conf;
            int ds_4to6;
            int ds_6to4;
        } ds_cases[] = {
            { "diffserv-4to6 copy\n", DIFFSERV_COPY, DIFFSERV_COPY },
            { "diffserv-6to4 COPY\n", DIFFSERV_COPY, DIFFSERV_COPY },
            { "diffserv-4to6 0\n", 0, DIFFSERV_COPY },
            { "diffserv-6to4 0\n", DIFFSERV_COPY, 0 },
            { "diffserv-4to6 46\n", 46, DIFFSERV_COPY },
            { "diffserv-6to4 63\n", DIFFSERV_COPY, 63 },
            { "diffserv-4to6 046\n", 46, DIFFSERV_COPY },
            { "diffserv-4to6 8\ndiffserv-6to4 10\n", 8, 10 },
            { "diffserv-4to6 46\ndiffserv-4to6 Copy\n", DIFFSERV_COPY, DIFFSERV_COPY },
        };
        for (size_t i = 0; i < sizeof(ds_cases) / sizeof(ds_cases[0]); i++) {
            if(!print_fail_only) printf("TEST CASE: diffserv %zu\n", i);
            fd = fopen(conffile,"w");
            expect((long)fd,"fopen");
            if(!fd) return;
            fwrite(ds_cases[i].conf,strlen(ds_cases[i].conf),1,fd);
            fclose(fd);

            config_init();
            expect(!config_read(conffile),"Passed");
            tcfg.wkpf_strict = 1;
            tcfg.diffserv_4to6 = ds_cases[i].ds_4to6;
            tcfg.diffserv_6to4 = ds_cases[i].ds_6to4;
            test_config_compare();
            tcfg.diffserv_4to6 = DIFFSERV_COPY;
            tcfg.diffserv_6to4 = DIFFSERV_COPY;
            test_reset();
        }
    }

    /* Test Case - map invalid v4 addr */
    if(!print_fail_only) printf("TEST CASE: map invalid v4\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 192.168.fe.0 2001:db8::3\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - map invalid v6 addr */
    if(!print_fail_only) printf("TEST CASE: map invalid v6\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 192.168.255.0 2001:db8::hi\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - map non-matching mask */
    if(!print_fail_only) printf("TEST CASE: map non-matching mask\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 192.168.254.0/24 2001:db8::/116\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - map invalid v4 mask low */
    if(!print_fail_only) printf("TEST CASE: map invalid v4 mask low\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 192.168.254.0/-6 2001:db8::/116\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - map invalid v4 mask high */
    if(!print_fail_only) printf("TEST CASE: map invalid v4 mask high\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 192.168.254.0/67 2001:db8::/116\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - map invalid v6 mask low */
    if(!print_fail_only) printf("TEST CASE: map invalid v6 mask low\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 192.168.254.0/24 2001:db8::/-8\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - map invalid v6 mask high */
    if(!print_fail_only) printf("TEST CASE: map invalid v6 mask high\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 192.168.254.0/24 2001:db8::/6969\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - v4 has reserved addr */
    if(!print_fail_only) printf("TEST CASE: map reserved 4\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 233.0.1.1/24 2001:db8::/120\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - v6 has reserved addr */
    if(!print_fail_only) printf("TEST CASE: map reserved 6\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 192.168.0.0/24 fe80::/120\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - conflict */
    if(!print_fail_only) printf("TEST CASE: map4 overlaps\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 192.168.254.0/24 2001:db8::/120\nmap 192.168.254.0/24 2001:db8::/120\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - conflict */
    if(!print_fail_only) printf("TEST CASE: map6 overlaps\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map 192.168.253.0/24 2001:db8::/120\nmap 192.168.254.0/24 2001:db8::/120\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - dyn pool duplicate */
    if(!print_fail_only) printf("TEST CASE: dynamic pool duplicate\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "dynamic-pool 192.168.255.0/24\ndynamic-pool 192.168.254.0/24\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - dyn pool invalid v4 */
    if(!print_fail_only) printf("TEST CASE: dynamic pool duplicate\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "dynamic-pool 192.268.254.0/24\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - dyn pool reserved */
    if(!print_fail_only) printf("TEST CASE: dynamic pool reserved\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "dynamic-pool 225.0.0.1/16\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - dyn pool /32 */
    if(!print_fail_only) printf("TEST CASE: dynamic pool /32\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "dynamic-pool 192.168.100.1/32\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - dyn pool /4 */
    if(!print_fail_only) printf("TEST CASE: dynamic pool /4\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "dynamic-pool 10.0.0.0/4\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - data dir duplicate */
    if(!print_fail_only) printf("TEST CASE: data dir duplicate\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "data-dir /var/lib/tayga\ndata-dir /var/spool/tayga\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - data dir invalid */
    if(!print_fail_only) printf("TEST CASE: data dir relative\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "data-dir var/spool/tayga\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - map file duplicate */
    printf("TEST CASE: map file duplicate\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "map-file /var/lib/tayga/static.map\nmap-file static.map\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - offlink mtu  */
    if(!print_fail_only) printf("TEST CASE: offlink mtu duplicate\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "offlink-mtu 1500\nofflink-mtu 1440\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - offlink mtu  */
    if(!print_fail_only) printf("TEST CASE: offlink mtu too low\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "offlink-mtu 1200\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - offlink mtu  */
    if(!print_fail_only) printf("TEST CASE: offlink mtu too high\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "offlink-mtu 120000\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - offlink mtu  */
    if(!print_fail_only) printf("TEST CASE: offlink mtu not a number\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "offlink-mtu 0x1235\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - workers  */
    if(!print_fail_only) printf("TEST CASE: workers duplicate\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "workers 6\nworkesr 4\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - workers  */
    if(!print_fail_only) printf("TEST CASE: workers too low\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "workers -1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - workers */
    if(!print_fail_only) printf("TEST CASE: workers too high\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "workers 12000\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

#if MAX_WORKERS <= 0
    /* Test Case - workers are zero, but max workers is configured to zero */
    if(!print_fail_only) printf("TEST CASE: workers compiled to zero\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "workers 0\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();
#endif

    /* Test Case - workers  */
    if(!print_fail_only) printf("TEST CASE: workers not a number\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "workers 0x6\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - log duplicate*/
    if(!print_fail_only) printf("TEST CASE: log duplicate\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "log drop\nlog reject\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - log invalid arg*/
    if(!print_fail_only) printf("TEST CASE: log invalid arg\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "log something\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-up invalid  */
    if(!print_fail_only) printf("TEST CASE: tun-up invalid\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-up hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-up blank  */
    if(!print_fail_only) printf("TEST CASE: tun-up blank\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-up\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-backpressure invalid  */
    if(!print_fail_only) printf("TEST CASE: tun-backpressure invalid\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-backpressure hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-backpressure blank  */
    if(!print_fail_only) printf("TEST CASE: tun-backpressure blank\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-backpressure\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-ip blank */
    if(!print_fail_only) printf("TEST CASE: tun-ip blank\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-ip\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-ip garbage */
    if(!print_fail_only) printf("TEST CASE: tun-ip garbage\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-ip hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-ip invalid ipv6 too long */
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv6 too long\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-ip 2001:db8::1/129\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-ip invalid ipv6 too short */
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv6 too short\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-ip 2001:db8::1/-1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-ip invalid ipv6 not a number */
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv6 not a number\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-ip 2001:db8::1/hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-ip invalid ipv4 hex*/
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv4 hex\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-ip 192.168.0.b\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-ip invalid ipv4 not enough digits*/
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv4 not enough digits\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-ip 192.168.0\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-ip invalid ipv4 prefix low*/
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv4 prefix low\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-ip 192.168.0.0/-1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-ip invalid ipv4 prefix high*/
    if(!print_fail_only) printf("TEST CASE: tun-ip invalid ipv4 prefix high\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-ip 192.168.0.0/33\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-route garbage */
    if(!print_fail_only) printf("TEST CASE: tun-route garbage\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-route hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-route invalid ipv6 too long */
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv6 too long\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-route 2001:db8::1/129\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-route invalid ipv6 too short */
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv6 too short\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-route 2001:db8::1/-1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-route invalid ipv6 not a number */
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv6 not a number\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-route 2001:db8::1/hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-route invalid ipv4 hex*/
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv4 hex\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-route 192.168.0.b\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-route invalid ipv4 not enough digits*/
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv4 not enough digits\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-route 192.168.0\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-route invalid ipv4 prefix low*/
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv4 prefix low\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-route 192.168.0.0/-1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - tun-route invalid ipv4 prefix high*/
    if(!print_fail_only) printf("TEST CASE: tun-route invalid ipv4 prefix high\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "tun-route 192.168.0.0/33\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - unknown option  */
    if(!print_fail_only) printf("TEST CASE: unknown option\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "unbknown 4\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - unknown option  */
    if(!print_fail_only) printf("TEST CASE: too many tokens\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "log a b c d e f g h i j k l m n o p\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Test Case - unknown option  */
    if(!print_fail_only) printf("TEST CASE: wrong number of args\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "ipv4-addr 192.168.0.0 192.168.1.0\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(config_read(conffile),"Failed");
    test_reset();

    /* Parse all config options */
    testcase = "#config for tayga\n"
        "tun-device nat64\n"
        "ipv4-addr 192.168.255.1\n"
        "ipv6-addr 2001:db8:1::2\n"
        "icmp-unmapped-src 203.0.113.7\n"
        "prefix 64:ff9b::/96\n"
        "wkpf-strict yes\n"
        "dynamic-pool 192.168.255.0/24\n"
        "data-dir /var/lib/tayga\n"
        "map-file static.map\n"
        "map 192.168.5.42 2001:db8:1:4444::1\n"
        "map 192.168.6.0/24 2001:db8:1:4445::/120\n"
        "udp-cksum-mode drop\n"
        "flow-label 3tuple\n"
        "diffserv-4to6 0\n"
        "diffserv-6to4 46\n"
        "log drop reject icmp self dyn \n"
        "offlink-mtu 1492\n"
#if MAX_WORKERS > 0
        "workers 7\n"
#endif
        "tun-up yes\n"
        "tun-backpressure yes\n"
        "tun-ip 192.168.0.0/24\n"
        "tun-ip 2001:db8:6969::/64\n"
        "tun-route 192.168.255.0/24\n"
        "tun-route 64:ff9b::/96\n";
    if(!print_fail_only) printf("TEST CASE: all config options\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(!config_read(conffile),"Passed");
    strcpy(tcfg.data_dir,"/var/lib/tayga");
    strcpy(tcfg.tundev,"nat64");
    strcpy(tcfg.map_file,"static.map");
    tcfg.local_addr4.s_addr = htonl(0xc0a8ff01);
    tcfg.icmp_unmapped_src.s_addr = htonl(0xcb007107);
    tcfg.local_addr6.s6_addr32[0] = htonl(0x20010db8);
    tcfg.local_addr6.s6_addr32[1] = htonl(0x00010000);
    tcfg.local_addr6.s6_addr32[3] = htonl(0x00000002);
    tcfg.ipv6_offlink_mtu = 1492;
    tcfg.flow_label_mode = FLOW_LABEL_3TUPLE;
    tcfg.diffserv_4to6 = 0;
    tcfg.diffserv_6to4 = 46;
#if MAX_WORKERS > 0
    tcfg.workers = 7;
#else
    tcfg.workers = -1;
#endif
    tcfg.log_opts = (LOG_OPT_DROP | LOG_OPT_ICMP | LOG_OPT_REJECT | LOG_OPT_SELF | LOG_OPT_DYN | LOG_OPT_CONFIG);
    tcfg.tun_up = 1;
    tcfg.tun_backpressure = 1;
    tmap4[0] = "192.168.5.42/32 type 0 mask 255.255.255.255";
    tmap4[1] = "192.168.255.0/24 type 2 mask 255.255.255.0";
    tmap4[2] = "192.168.6.0/24 type 0 mask 255.255.255.0";
    tmap4[3] = "0.0.0.0/0 type 1 mask 0.0.0.0";
    tmap4[4] = 0;
    tmap6[0] = "2001:db8:1:4444::1/128 type 0 mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";
    tmap6[1] = "2001:db8:1:4445::/120 type 0 mask ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff00";
    tmap6[2] = "64:ff9b::/96 type 1 mask ffff:ffff:ffff:ffff:ffff:ffff::";
    tmap6[3] = 0;
    tun_ip[0] = "192.168.0.0/24";
    tun_ip[1] = "2001:db8:6969::/64";
    tun_ip[2] = 0;
    tun_route[0] = "192.168.255.0/24";
    tun_route[1] = "64:ff9b::/96";
    tun_route[2] = 0;
    test_config_compare();
    test_reset();
}

void test_config_validate() {
    char * conffile = "unit_conffile.conf";
    FILE * fd;
    char * testcase;
    tmap4[0] = 0;
    tmap6[0] = 0;

    printf("TEST CASES FOR CONFIG VALIDATE\n");

    /* No config loading has been done */
    if(!print_fail_only) printf("TEST CASE: no config loaded\n");
    
    config_init();
    expect(config_validate(),"Validate Failed");
    test_reset();

    /* Empty conf file */
    if(!print_fail_only) printf("TEST CASE: read an empty conf file\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "#hello\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    test_reset();

    /* Only a prefix */
    if(!print_fail_only) printf("TEST CASE: prefix only\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");
    test_reset();

    /* ipv4-addr */
    if(!print_fail_only) printf("TEST CASE: prefix, ipv4\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");
    test_reset();

    /* ipv4-addr overlaps with map */
    if(!print_fail_only) printf("TEST CASE: ipv4 overlaps with map\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "map 192.168.255.0 2001:db8::1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");
    test_reset();

    /* ipv6-addr is within well known prefix */
    if(!print_fail_only) printf("TEST CASE: ipv6 within wkpf\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "ipv6-addr 64:ff9b::1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");
    test_reset();

    /* ipv6-addr is within configured prefix */
    if(!print_fail_only) printf("TEST CASE: ipv6 within prefix\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 3fff:6464::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "ipv6-addr 3fff:6464::1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");
    test_reset();

    /* ipv6-addr overlap */
    if(!print_fail_only) printf("TEST CASE: ipv6 within prefix\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "ipv6-addr 2001:db8::1\n"
        "map 192.168.255.1 2001:db8::1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");
    test_reset();

    /* prefix not specified */
    if(!print_fail_only) printf("TEST CASE: no prefix no ipv6-addr\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "ipv4-addr 192.168.255.0\n"
        "map 192.168.255.1 2001:db8::1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");
    test_reset();

    /* no tun device */
    if(!print_fail_only) printf("TEST CASE: no tun-device\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "ipv6-addr 2001:db8::1\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");
    test_reset();

    /* wkfp not strict and non global addr */
    if(!print_fail_only) printf("TEST CASE: no prefix no ipv6-addr\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "wkpf-strict no\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    /* Combined with offlink MTU test*/
    gcfg.ipv6_offlink_mtu = 0;
    expect(!config_validate(),"Validate Passed");
    expectl(gcfg.ipv6_offlink_mtu,MTU_MIN,"Min MTU");
    expectl(getenv_case,0,"Getenv Called");
    /* Combined with STATE_DIRECTORY test */
    expects(gcfg.data_dir,"/var/lib/tayga",15,"data_dir");
    test_reset();

    /* state directory not absolute */
    if(!print_fail_only) printf("TEST CASE: state dir not absolute\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "wkpf-strict no\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 2;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");
    test_reset();

    /* state directory too long */
    if(!print_fail_only) printf("TEST CASE: state dir too long\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "wkpf-strict no\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 3;
    expect(!config_read(conffile),"Read Passed");
    expect(config_validate(),"Validate Failed");
    expectl(getenv_case,0,"Getenv Called");
    test_reset();

    /* state directory multiple paths */
    if(!print_fail_only) printf("TEST CASE: state dir multiple paths\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 64:ff9b::/96\n"
        "ipv4-addr 192.168.255.0\n"
        "wkpf-strict no\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);
    
    config_init();
    getenv_case = 4;
    expect(!config_read(conffile),"Read Passed");
    expect(!config_validate(),"Validate Passed");
    expectl(getenv_case,0,"Getenv Called");
    expects(gcfg.data_dir,"/var/lib/tayga",15,"data_dir");
    test_reset();

    /* icmp-unmapped-src unset -> default 192.0.0.8 */
    if(!print_fail_only) printf("TEST CASE: icmp-unmapped-src default\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 3fff:6464::/96\n"
        "ipv4-addr 192.168.255.1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expectl(gcfg.icmp_unmapped_src.s_addr, 0, "icmp_unmapped_src unset");
    expect(!config_validate(),"Validate Passed");
    expectl(gcfg.icmp_unmapped_src.s_addr, htonl(0xc0000008), "icmp_unmapped_src");
    test_reset();

    /* icmp-unmapped-src self -> ipv4-addr */
    if(!print_fail_only) printf("TEST CASE: icmp-unmapped-src self\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 3fff:6464::/96\n"
        "icmp-unmapped-src self\n"
        "ipv4-addr 192.168.255.1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(!config_validate(),"Validate Passed");
    expectl(gcfg.icmp_unmapped_src.s_addr, htonl(0xc0a8ff01), "icmp_unmapped_src");
    test_reset();

    /* icmp-unmapped-src explicit address (RFC 6791) */
    if(!print_fail_only) printf("TEST CASE: icmp-unmapped-src address\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 3fff:6464::/96\n"
        "ipv4-addr 192.168.255.1\n"
        "icmp-unmapped-src 203.0.113.7\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(!config_validate(),"Validate Passed");
    expectl(gcfg.icmp_unmapped_src.s_addr, htonl(0xcb007107), "icmp_unmapped_src");
    test_reset();

    /* icmp-unmapped-src link-local (warning only) */
    if(!print_fail_only) printf("TEST CASE: icmp-unmapped-src link local\n");
    fd = fopen(conffile,"w");
    expect((long)fd,"fopen");
    if(!fd) return;
    testcase = "prefix 3fff:6464::/96\n"
        "ipv4-addr 192.168.255.1\n"
        "icmp-unmapped-src 169.254.0.1\n"
        "tun-device nat64\n";
    fwrite(testcase,strlen(testcase),1,fd);
    fclose(fd);

    config_init();
    getenv_case = 1;
    expect(!config_read(conffile),"Read Passed");
    expect(!config_validate(),"Validate Passed");
    expectl(gcfg.icmp_unmapped_src.s_addr, htonl(0xa9fe0001), "icmp_unmapped_src");
    test_reset();

}

int main(void) {
    /* Test function or config_init */
    test_config_init();

    /* Test function for config_read */
    test_config_read();

    /* Test function for config_validate */
    test_config_validate();

    /* Return final status */
    return overall();
}
