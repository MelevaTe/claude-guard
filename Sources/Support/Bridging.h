#include "ProcessIdentity.h"
#include <IOKit/IOMessage.h>

enum {
    CGPowerCanSleep = kIOMessageCanSystemSleep,
    CGPowerWillSleep = kIOMessageSystemWillSleep,
    CGPowerDidWake = kIOMessageSystemHasPoweredOn
};
