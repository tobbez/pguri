PKG_CONFIG = pkg-config

EXTENSION = uri
MODULE_big = uri
OBJS = uri.o
DATA = uri--1.2.sql

PG_CPPFLAGS += $(shell $(PKG_CONFIG) --cflags-only-I liburiparser) -Wno-int-conversion
SHLIB_LINK += $(shell $(PKG_CONFIG) --libs liburiparser)

REGRESS = init test escape
REGRESS_OPTS = --inputdir=test

PG_CONFIG ?= pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
