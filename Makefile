CXX = g++
CXXFLAGS = -Wall -Wextra -std=c++17
LDFLAGS = -lpcap

TARGET = tcp-block
SRCS = main.cpp

all: $(TARGET)

$(TARGET): $(SRCS)
	$(CXX) $(CXXFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
