#include "cli.h"
#include "mock_service.h"

int main()
{
    MockService service; // TODO: thay bằng cài đặt thật
    runCli(service);
    return 0;
}
