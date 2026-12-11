/*
   3proxy library entry point (see the 3PROXY_BUILD_LIBRARY CMake option)

   (c) 2002-2026 by Vladimir Dubrovin <vlad@3proxy.org>

   please read License Agreement

*/

/*
 * proxy3_main() is the ordinary 3proxy main() compiled into lib3proxy with
 * main renamed. An embedder runs it on its own thread with a configuration
 * file path as argv[1]:
 *
 *     pthread_create(..., proxy3_main_entry, NULL), where the thread calls
 *     proxy3_main(2, (char *[]){"lib3proxy", "/path/to/3proxy.cfg", NULL});
 *
 * proxy3_main() blocks in the configuration loop. Delivering SIGTERM to the
 * process makes it shut the services down and return; SIGUSR1 reloads the
 * configuration file. Identification strings of the library build read
 * "lib3proxy" (PROXY_IDENT in src/stringtable.c).
 *
 * proxy3_main() may be run again after it returns (stop flags and logger
 * state are reset at entry/start, see 3e1a163): stop with SIGTERM, join,
 * start again. While it runs, SIGUSR1 reloads the configuration.
 */
#ifndef PROXY3LIB_H
#define PROXY3LIB_H

#ifdef __cplusplus
extern "C" {
#endif

int proxy3_main(int argc, char **argv);

#ifdef __cplusplus
}
#endif

#endif /* PROXY3LIB_H */
