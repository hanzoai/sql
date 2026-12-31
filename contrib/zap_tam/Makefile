# contrib/zap_tam/Makefile

MODULE_big = zap_tam
OBJS = \
	$(WIN32RES) \
	zap_tam.o \
	zap_tuple.o \
	zap_store.o \
	zap_store_local.o
PGFILEDESC = "zap_tam - Hanzo SQL native ZapDB Table Access Method"

ifeq ($(USE_LIBZAPDB),1)
PG_CPPFLAGS += -DHAVE_LIBZAPDB
SHLIB_LINK += -lzapdb
endif

EXTENSION = zap_tam
DATA = zap_tam--1.0.sql

REGRESS = zap_tam

ifdef USE_PGXS
PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
else
subdir = contrib/zap_tam
top_builddir = ../..
include $(top_builddir)/src/Makefile.global
include $(top_srcdir)/contrib/contrib-global.mk
endif
