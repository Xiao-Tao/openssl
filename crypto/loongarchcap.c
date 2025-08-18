#include "loongarch_arch.h"
#include <sys/auxv.h>

#define CPUCFG_LSX_BIT 6
#define CPUCFG_LASX_BIT 7

#define AT_HWCAP_LSX_BIT 4
#define AT_HWCAP_LASX_BIT 5

unsigned int OPENSSL_loongarchcap_P = 0;
unsigned int OPENSSL_loongarch_hwcap_P = 0;

void OPENSSL_cpuid_setup(void)
{
	unsigned long hwcap;
	unsigned int reg = 0;
	hwcap = getauxval(AT_HWCAP);
        OPENSSL_loongarch_hwcap_P = hwcap;
	if(hwcap & (1<<AT_HWCAP_LSX_BIT))
	{
		reg |= (1<<CPUCFG_LSX_BIT);
	}
	if(hwcap & (1<<AT_HWCAP_LASX_BIT))
	{
		reg |= (1<<CPUCFG_LASX_BIT);
	}
	OPENSSL_loongarchcap_P = reg;
}
