# Settings for the shared packaging step of go-makefile.
BINARY := agent-gate-hook
CMD := .
BUNDLE_ID := io.goodkind.agent-gate-hook
GO_MK_MODULES := go-build.mk go-release.mk

include ../bootstrap.mk
