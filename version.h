/*
 * Version of the latest release, used by builds without git, such as
 * GitHub's source tarballs. The pre-release PR updates TAYGA_VERSION.
 *
 * Builds from a git checkout override all three values with -D flags that
 * the Makefile derives from git. git archive fills in TAYGA_COMMIT
 * (export-subst, see .gitattributes).
 */
#ifndef __TAYGA_VERSION_H__
#define __TAYGA_VERSION_H__

#ifndef TAYGA_VERSION
#define TAYGA_VERSION "0.9.7"
#endif

#ifndef TAYGA_BRANCH
#define TAYGA_BRANCH  "release"
#endif

#ifndef TAYGA_COMMIT
#define TAYGA_COMMIT  "$Format:%H$"
#endif

#endif /* #ifndef __TAYGA_VERSION_H__ */
