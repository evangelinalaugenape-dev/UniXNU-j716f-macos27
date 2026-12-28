// SPDX-License-Identifier: BSD-2-Clause-Patent
// J716F board probe for unmodified upstream SoftwareAES (drivers/SoftwareAES/NativeAES.cpp)
// on macOS 27.3 (26C5035r). AppleImage4 matches /defaults and waits indefinitely for an
// IOAESAccelerator service while holding its expert lock; without it IOKit never goes quiet
// and WindowServer stalls.
// Adapted from UniXNU-sheng / UniXNU-pipa-macos27 SoftwareAesProbe.cpp (BSD-2-Clause-Patent).
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <kern/thread.h>
#include <libkern/OSKextLib.h>
#include <libkern/c++/OSMetaClass.h>
#include <mach/kmod.h>

extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void j716f_native_aes_static_init(void) __asm__("__GLOBAL__sub_I_NativeAES.cpp");

extern "C" volatile int j716f_software_aes_state = 0;

namespace {

void fail(int step) {
  j716f_software_aes_state = -step;
  IOLog("[J716F aes] SoftwareAES not started (%d)\n", -step);
  thread_terminate(current_thread());
}

void worker(void *, wait_result_t) {
  const OSReturn loaded = OSKextLoadKextWithIdentifier("com.apple.iokit.IOCryptoAcceleratorFamily");
  if (loaded != kOSReturnSuccess && loaded != kOSKextReturnStartStopError) fail(1);

  void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!handle) fail(2);
  j716f_native_aes_static_init();
  if (OSMetaClass::postModLoad(handle)) fail(3);

  OSObject *object = OSMetaClass::allocClassWithName("NativeAES");
  IOService *aes = OSDynamicCast(IOService, object);
  IOService *parent = IOService::getResourceService();
  if (!aes || !parent || !aes->init()) {
    OSSafeReleaseNULL(object);
    fail(4);
  }
  if (!aes->attach(parent)) {
    aes->release();
    fail(5);
  }
  // NativeAES::start() runs the NIST known-answer tests and registers the IOAESAccelerator service.
  if (!aes->start(parent)) {
    aes->detach(parent);
    aes->release();
    fail(6);
  }
  aes->release();
  j716f_software_aes_state = 1;
  IOLog("[J716F aes] IOAESAccelerator registered\n");
  thread_terminate(current_thread());
}

}  // namespace

extern "C" void j716f_software_aes_probe(void) {
  if (j716f_software_aes_state != 0) return;
  thread_t thread = nullptr;
  if (kernel_thread_start(worker, nullptr, &thread) == KERN_SUCCESS) {
    thread_deallocate(thread);
  } else {
    j716f_software_aes_state = -7;
  }
}
