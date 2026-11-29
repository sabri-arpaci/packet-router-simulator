CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -Iinclude
TARGET = packet_sim.exe

SRCS = src/main.c
OBJS = $(SRCS:.c=.o)

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) -o $(TARGET)

run: $(TARGET)
	./$(TARGET)

clean:
	del /Q $(TARGET) 2>nul || exit 0
