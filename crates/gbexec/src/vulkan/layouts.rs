// SPDX-License-Identifier: GPL-2.0-only
//! What differs between Vulkan for 32-bit and for 64-bit programs of Windows. Written by `scripts/vulkan_layouts.py` from the
//! description of Vulkan 1.4.363 by Khronos (`vk.xml`, Apache-2.0 or MIT). Do not change it by hand.

pub use functions::FUNCTIONS;
pub use structures::{STRUCTURES, WITH_KIND};

/// Extensions that 32-bit programs do not get
pub const LEFT_OUT: [&str; 49] = [
    "VK_AMDX_dense_geometry_format",
    "VK_AMDX_shader_enqueue",
    "VK_ANDROID_external_format_resolve",
    "VK_ANDROID_external_memory_android_hardware_buffer",
    "VK_EXT_acquire_xlib_display",
    "VK_EXT_directfb_surface",
    "VK_EXT_external_memory_metal",
    "VK_EXT_metal_objects",
    "VK_EXT_metal_surface",
    "VK_FUCHSIA_buffer_collection",
    "VK_FUCHSIA_external_memory",
    "VK_FUCHSIA_external_semaphore",
    "VK_FUCHSIA_imagepipe_surface",
    "VK_GGP_frame_token",
    "VK_GGP_stream_descriptor_surface",
    "VK_KHR_android_surface",
    "VK_KHR_portability_enumeration",
    "VK_KHR_portability_subset",
    "VK_KHR_video_decode_av1",
    "VK_KHR_video_decode_h264",
    "VK_KHR_video_decode_h265",
    "VK_KHR_video_decode_queue",
    "VK_KHR_video_decode_vp9",
    "VK_KHR_video_encode_av1",
    "VK_KHR_video_encode_feedback2",
    "VK_KHR_video_encode_h264",
    "VK_KHR_video_encode_h265",
    "VK_KHR_video_encode_intra_refresh",
    "VK_KHR_video_encode_quantization_map",
    "VK_KHR_video_encode_queue",
    "VK_KHR_video_maintenance1",
    "VK_KHR_video_maintenance2",
    "VK_KHR_video_queue",
    "VK_KHR_wayland_surface",
    "VK_KHR_xcb_surface",
    "VK_KHR_xlib_surface",
    "VK_LUNARG_direct_driver_loading",
    "VK_MVK_ios_surface",
    "VK_MVK_macos_surface",
    "VK_NN_vi_surface",
    "VK_NVX_binary_import",
    "VK_NV_cuda_kernel_launch",
    "VK_NV_displacement_micromap",
    "VK_OHOS_external_memory",
    "VK_OHOS_surface",
    "VK_QNX_external_memory_screen_buffer",
    "VK_QNX_screen_surface",
    "VK_SEC_ubm_surface",
    "VK_VALVE_video_encode_rgb_conversion",
];

mod structures {
use crate::vulkan::program32::{Field, Field::*, Length::*, Structure};

/// How many of the structures, which are the first, say their kind
pub const WITH_KIND: usize = 1045;

/// `kind`, the bytes of a 32-bit and of a 64-bit program, whether another structure can follow, the members
pub static STRUCTURES: [Structure; 1076] = [
    s(1, 32, 64, true, &[Same(8, 16, 4), Structures(12, 24, 1045, One), Same(16, 32, 4), Addresses(20, 40, None, At(16)), Same(24, 48, 4), Addresses(28, 56, None, At(24))]), // VkInstanceCreateInfo
    s(2, 24, 40, true, &[Same(8, 16, 12), Address(20, 32)]), // VkDeviceQueueCreateInfo
    s(3, 40, 72, true, &[Same(8, 16, 8), Structures(16, 24, 1, At(12)), Same(20, 32, 4), Addresses(24, 40, None, At(20)), Same(28, 48, 4), Addresses(32, 56, None, At(28)), Address(36, 64)]), // VkDeviceCreateInfo
    s(4, 36, 72, true, &[Same(8, 16, 4), Address(12, 24), Address(16, 32), Same(20, 40, 4), Objects(24, 48, At(20)), Same(28, 56, 4), Address(32, 64)]), // VkSubmitInfo
    s(5, 24, 32, true, &[Same(8, 16, 12)]), // VkMemoryAllocateInfo
    s(6, 32, 40, true, &[Same(8, 16, 24)]), // VkMappedMemoryRange
    s(7, 48, 96, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4), Structures(20, 40, 1069, At(16)), Same(24, 48, 4), Structures(28, 56, 1071, At(24)), Same(32, 64, 4), Structures(36, 72, 1070, At(32)), Same(40, 80, 4), Address(44, 88)]), // VkBindSparseInfo
    s(8, 12, 24, true, &[Same(8, 16, 4)]), // VkFenceCreateInfo
    s(9, 12, 24, true, &[Same(8, 16, 4)]), // VkSemaphoreCreateInfo
    s(10, 12, 24, true, &[Same(8, 16, 4)]), // VkEventCreateInfo
    s(11, 24, 32, true, &[Same(8, 16, 16)]), // VkQueryPoolCreateInfo
    s(12, 40, 56, true, &[Same(8, 16, 28), Address(36, 48)]), // VkBufferCreateInfo
    s(13, 48, 56, true, &[Same(8, 16, 40)]), // VkBufferViewCreateInfo
    s(14, 68, 88, true, &[Same(8, 16, 52), Address(60, 72), Same(64, 80, 4)]), // VkImageCreateInfo
    s(15, 72, 80, true, &[Same(8, 16, 60)]), // VkImageViewCreateInfo
    s(16, 20, 40, true, &[Same(8, 16, 4), Size(12, 24), Address(16, 32)]), // VkShaderModuleCreateInfo
    s(17, 20, 40, true, &[Same(8, 16, 4), Size(12, 24), Address(16, 32)]), // VkPipelineCacheCreateInfo
    s(18, 32, 48, true, &[Same(8, 16, 16), Address(24, 32), Structures(28, 40, 1072, One)]), // VkPipelineShaderStageCreateInfo
    s(19, 28, 48, true, &[Same(8, 16, 8), Address(16, 24), Same(20, 32, 4), Address(24, 40)]), // VkPipelineVertexInputStateCreateInfo
    s(20, 20, 32, true, &[Same(8, 16, 12)]), // VkPipelineInputAssemblyStateCreateInfo
    s(21, 16, 24, true, &[Same(8, 16, 8)]), // VkPipelineTessellationStateCreateInfo
    s(22, 28, 48, true, &[Same(8, 16, 8), Address(16, 24), Same(20, 32, 4), Address(24, 40)]), // VkPipelineViewportStateCreateInfo
    s(23, 52, 64, true, &[Same(8, 16, 44)]), // VkPipelineRasterizationStateCreateInfo
    s(24, 36, 48, true, &[Same(8, 16, 16), Address(24, 32), Same(28, 40, 8)]), // VkPipelineMultisampleStateCreateInfo
    s(25, 96, 104, true, &[Same(8, 16, 88)]), // VkPipelineDepthStencilStateCreateInfo
    s(26, 44, 56, true, &[Same(8, 16, 16), Address(24, 32), Same(28, 40, 16)]), // VkPipelineColorBlendStateCreateInfo
    s(27, 20, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkPipelineDynamicStateCreateInfo
    s(28, 96, 144, true, &[Same(8, 16, 8), Structures(16, 24, 17, At(12)), Structures(20, 32, 18, One), Structures(24, 40, 19, One), Structures(28, 48, 20, One), Structures(32, 56, 21, One), Structures(36, 64, 22, One), Structures(40, 72, 23, One), Structures(44, 80, 24, One), Structures(48, 88, 25, One), Structures(52, 96, 26, One), Same(56, 104, 36)]), // VkGraphicsPipelineCreateInfo
    s(29, 72, 96, true, &[Same(8, 16, 4), Inner(16, 24, 17, 1), Same(48, 72, 20)]), // VkComputePipelineCreateInfo
    s(30, 28, 48, true, &[Same(8, 16, 8), Address(16, 24), Same(20, 32, 4), Address(24, 40)]), // VkPipelineLayoutCreateInfo
    s(31, 72, 80, true, &[Same(8, 16, 64)]), // VkSamplerCreateInfo
    s(32, 20, 32, true, &[Same(8, 16, 8), Structures(16, 24, 1054, At(12))]), // VkDescriptorSetLayoutCreateInfo
    s(33, 24, 40, true, &[Same(8, 16, 12), Address(20, 32)]), // VkDescriptorPoolCreateInfo
    s(34, 24, 40, true, &[Same(8, 16, 12), Address(20, 32)]), // VkDescriptorSetAllocateInfo
    s(35, 48, 64, true, &[Same(8, 16, 24), Address(32, 40), Address(36, 48), Address(40, 56)]), // VkWriteDescriptorSet
    s(36, 48, 56, true, &[Same(8, 16, 36)]), // VkCopyDescriptorSet
    s(37, 48, 64, true, &[Same(8, 16, 20), Address(28, 40), Same(32, 48, 12)]), // VkFramebufferCreateInfo
    s(38, 36, 64, true, &[Same(8, 16, 8), Address(16, 24), Same(20, 32, 4), Structures(24, 40, 1074, At(20)), Same(28, 48, 4), Address(32, 56)]), // VkRenderPassCreateInfo
    s(39, 16, 24, true, &[Same(8, 16, 8)]), // VkCommandPoolCreateInfo
    s(40, 24, 32, true, &[Same(8, 16, 16)]), // VkCommandBufferAllocateInfo
    s(41, 48, 56, true, &[Same(8, 16, 36)]), // VkCommandBufferInheritanceInfo
    s(42, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 40, One)]), // VkCommandBufferBeginInfo
    s(43, 48, 64, true, &[Same(8, 16, 36), Address(44, 56)]), // VkRenderPassBeginInfo
    s(44, 48, 56, true, &[Same(8, 16, 40)]), // VkBufferMemoryBarrier
    s(45, 64, 72, true, &[Same(8, 16, 52)]), // VkImageMemoryBarrier
    s(46, 16, 24, true, &[Same(8, 16, 8)]), // VkMemoryBarrier
    s(49, 56, 64, true, &[Same(8, 16, 48)]), // VkPhysicalDeviceVulkan11Features
    s(50, 104, 112, true, &[Same(8, 16, 96)]), // VkPhysicalDeviceVulkan11Properties
    s(51, 196, 208, true, &[Same(8, 16, 188)]), // VkPhysicalDeviceVulkan12Features
    s(52, 728, 736, true, &[Same(8, 16, 716)]), // VkPhysicalDeviceVulkan12Properties
    s(53, 68, 80, true, &[Same(8, 16, 60)]), // VkPhysicalDeviceVulkan13Features
    s(54, 208, 216, true, &[Same(8, 16, 200)]), // VkPhysicalDeviceVulkan13Properties
    s(55, 92, 104, true, &[Same(8, 16, 84)]), // VkPhysicalDeviceVulkan14Features
    s(56, 120, 144, true, &[Same(8, 16, 80), Address(88, 96), Same(92, 104, 4), Address(96, 112), Same(100, 120, 20)]), // VkPhysicalDeviceVulkan14Properties
    s(1000001000, 88, 104, true, &[Same(8, 16, 52), Address(60, 72), Same(64, 80, 24)]), // VkSwapchainCreateInfoKHR
    s(1000001001, 32, 64, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4), Address(20, 40), Address(24, 48), Address(28, 56)]), // VkPresentInfoKHR
    s(1000002000, 24, 32, true, &[Same(8, 16, 16)]), // VkDisplayModeCreateInfoKHR
    s(1000002001, 56, 64, true, &[Same(8, 16, 44)]), // VkDisplaySurfaceCreateInfoKHR
    s(1000003000, 44, 56, true, &[Same(8, 16, 36)]), // VkDisplayPresentInfoKHR
    s(1000009000, 20, 40, true, &[Same(8, 16, 4), Address(12, 24), Address(16, 32)]), // VkWin32SurfaceCreateInfoKHR
    s(1000011000, 20, 40, true, &[Same(8, 16, 4), Address(16, 32)]), // VkDebugReportCallbackCreateInfoEXT
    s(1000018000, 12, 24, true, &[Same(8, 16, 4)]), // VkPipelineRasterizationStateRasterizationOrderAMD
    s(1000022000, 32, 40, true, &[Same(8, 16, 16), Address(24, 32)]), // VkDebugMarkerObjectNameInfoEXT
    s(1000022001, 40, 56, true, &[Same(8, 16, 24), Size(32, 40), Address(36, 48)]), // VkDebugMarkerObjectTagInfoEXT
    s(1000022002, 28, 40, true, &[Address(8, 16), Same(12, 24, 16)]), // VkDebugMarkerMarkerInfoEXT
    s(1000026000, 12, 24, true, &[Same(8, 16, 4)]), // VkDedicatedAllocationImageCreateInfoNV
    s(1000026001, 12, 24, true, &[Same(8, 16, 4)]), // VkDedicatedAllocationBufferCreateInfoNV
    s(1000026002, 24, 32, true, &[Same(8, 16, 16)]), // VkDedicatedAllocationMemoryAllocateInfoNV
    s(1000028000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceTransformFeedbackFeaturesEXT
    s(1000028001, 56, 64, true, &[Same(8, 16, 44)]), // VkPhysicalDeviceTransformFeedbackPropertiesEXT
    s(1000028002, 16, 24, true, &[Same(8, 16, 8)]), // VkPipelineRasterizationStateStreamCreateInfoEXT
    s(1000030000, 32, 40, true, &[Same(8, 16, 24)]), // VkImageViewHandleInfoNVX
    s(1000030001, 24, 32, true, &[Same(8, 16, 16)]), // VkImageViewAddressPropertiesNVX
    s(1000041000, 12, 24, true, &[Same(8, 16, 4)]), // VkTextureLODGatherFormatPropertiesAMD
    s(1000044000, 52, 72, true, &[Same(8, 16, 32), Structures(40, 48, 75, At(36)), Structures(44, 56, 75, One), Structures(48, 64, 75, One)]), // VkRenderingInfo
    s(1000044001, 64, 72, true, &[Same(8, 16, 52)]), // VkRenderingAttachmentInfo
    s(1000044002, 28, 40, true, &[Same(8, 16, 8), Address(16, 24), Same(20, 32, 8)]), // VkPipelineRenderingCreateInfo
    s(1000044003, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDynamicRenderingFeatures
    s(1000044004, 36, 56, true, &[Same(8, 16, 12), Address(20, 32), Same(24, 40, 12)]), // VkCommandBufferInheritanceRenderingInfo
    s(1000044006, 32, 40, true, &[Same(8, 16, 20)]), // VkRenderingFragmentShadingRateAttachmentInfoKHR
    s(1000044007, 24, 32, true, &[Same(8, 16, 12)]), // VkRenderingFragmentDensityMapAttachmentInfoEXT
    s(1000044008, 20, 40, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4)]), // VkAttachmentSampleCountInfoAMD
    s(1000044009, 16, 24, true, &[Same(8, 16, 8)]), // VkMultiviewPerViewAttributesInfoNVX
    s(1000050000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCornerSampledImageFeaturesNV
    s(1000053000, 32, 64, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4), Address(20, 40), Same(24, 48, 4), Address(28, 56)]), // VkRenderPassMultiviewCreateInfo
    s(1000053001, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceMultiviewFeatures
    s(1000053002, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceMultiviewProperties
    s(1000056000, 12, 24, true, &[Same(8, 16, 4)]), // VkExternalMemoryImageCreateInfoNV
    s(1000056001, 12, 24, true, &[Same(8, 16, 4)]), // VkExportMemoryAllocateInfoNV
    s(1000057000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkImportMemoryWin32HandleInfoNV
    s(1000057001, 16, 32, true, &[Address(8, 16), Same(12, 24, 4)]), // VkExportMemoryWin32HandleInfoNV
    s(1000058000, 36, 72, true, &[Same(8, 16, 4), Address(12, 24), Address(16, 32), Address(20, 40), Same(24, 48, 4), Address(28, 56), Address(32, 64)]), // VkWin32KeyedMutexAcquireReleaseInfoNV
    s(1000059000, 228, 240, true, &[Same(8, 16, 220)]), // VkPhysicalDeviceFeatures2
    s(1000059001, 824, 840, true, &[Inner(8, 16, 1064, 1)]), // VkPhysicalDeviceProperties2
    s(1000059002, 20, 32, true, &[Same(8, 16, 12)]), // VkFormatProperties2
    s(1000059003, 40, 48, true, &[Same(8, 16, 32)]), // VkImageFormatProperties2
    s(1000059004, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDeviceImageFormatInfo2
    s(1000059005, 32, 40, true, &[Same(8, 16, 24)]), // VkQueueFamilyProperties2
    s(1000059006, 528, 536, true, &[Same(8, 16, 520)]), // VkPhysicalDeviceMemoryProperties2
    s(1000059007, 28, 40, true, &[Same(8, 16, 20)]), // VkSparseImageFormatProperties2
    s(1000059008, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDeviceSparseImageFormatInfo2
    s(1000060000, 16, 24, true, &[Same(8, 16, 8)]), // VkMemoryAllocateFlagsInfo
    s(1000060003, 20, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkDeviceGroupRenderPassBeginInfo
    s(1000060004, 12, 24, true, &[Same(8, 16, 4)]), // VkDeviceGroupCommandBufferBeginInfo
    s(1000060005, 32, 64, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4), Address(20, 40), Same(24, 48, 4), Address(28, 56)]), // VkDeviceGroupSubmitInfo
    s(1000060006, 16, 24, true, &[Same(8, 16, 8)]), // VkDeviceGroupBindSparseInfo
    s(1000060007, 140, 152, true, &[Same(8, 16, 132)]), // VkDeviceGroupPresentCapabilitiesKHR
    s(1000060008, 16, 24, true, &[Same(8, 16, 8)]), // VkImageSwapchainCreateInfoKHR
    s(1000060009, 24, 32, true, &[Same(8, 16, 12)]), // VkBindImageMemorySwapchainInfoKHR
    s(1000060010, 48, 56, true, &[Same(8, 16, 36)]), // VkAcquireNextImageInfoKHR
    s(1000060011, 20, 40, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4)]), // VkDeviceGroupPresentInfoKHR
    s(1000060012, 12, 24, true, &[Same(8, 16, 4)]), // VkDeviceGroupSwapchainCreateInfoKHR
    s(1000060013, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkBindBufferMemoryDeviceGroupInfo
    s(1000060014, 24, 48, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4), Address(20, 40)]), // VkBindImageMemoryDeviceGroupInfo
    s(1000061000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkValidationFlagsEXT
    s(1000063000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderDrawParametersFeatures
    s(1000066000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceTextureCompressionASTCHDRFeatures
    s(1000067000, 12, 24, true, &[Same(8, 16, 4)]), // VkImageViewASTCDecodeModeEXT
    s(1000067001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceASTCDecodeFeaturesEXT
    s(1000068000, 24, 32, true, &[Same(8, 16, 16)]), // VkPipelineRobustnessCreateInfo
    s(1000068001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePipelineRobustnessFeatures
    s(1000068002, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDevicePipelineRobustnessProperties
    s(1000070000, 144, 288, true, &[Same(8, 16, 4), Object(12, 24, 32), Same(140, 280, 4)]), // VkPhysicalDeviceGroupProperties
    s(1000070001, 16, 32, true, &[Same(8, 16, 4), Objects(12, 24, At(8))]), // VkDeviceGroupDeviceCreateInfo
    s(1000071000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceExternalImageFormatInfo
    s(1000071001, 20, 32, true, &[Same(8, 16, 12)]), // VkExternalImageFormatProperties
    s(1000071002, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceExternalBufferInfo
    s(1000071003, 20, 32, true, &[Same(8, 16, 12)]), // VkExternalBufferProperties
    s(1000071004, 56, 64, true, &[Same(8, 16, 48)]), // VkPhysicalDeviceIDProperties
    s(1000072000, 12, 24, true, &[Same(8, 16, 4)]), // VkExternalMemoryBufferCreateInfo
    s(1000072001, 12, 24, true, &[Same(8, 16, 4)]), // VkExternalMemoryImageCreateInfo
    s(1000072002, 12, 24, true, &[Same(8, 16, 4)]), // VkExportMemoryAllocateInfo
    s(1000073000, 20, 40, true, &[Same(8, 16, 4), Address(12, 24), Address(16, 32)]), // VkImportMemoryWin32HandleInfoKHR
    s(1000073001, 20, 40, true, &[Address(8, 16), Same(12, 24, 4), Address(16, 32)]), // VkExportMemoryWin32HandleInfoKHR
    s(1000073002, 12, 24, true, &[Same(8, 16, 4)]), // VkMemoryWin32HandlePropertiesKHR
    s(1000073003, 24, 32, true, &[Same(8, 16, 12)]), // VkMemoryGetWin32HandleInfoKHR
    s(1000074000, 16, 24, true, &[Same(8, 16, 8)]), // VkImportMemoryFdInfoKHR
    s(1000074001, 12, 24, true, &[Same(8, 16, 4)]), // VkMemoryFdPropertiesKHR
    s(1000074002, 24, 32, true, &[Same(8, 16, 12)]), // VkMemoryGetFdInfoKHR
    s(1000075000, 36, 72, true, &[Same(8, 16, 4), Address(12, 24), Address(16, 32), Address(20, 40), Same(24, 48, 4), Address(28, 56), Address(32, 64)]), // VkWin32KeyedMutexAcquireReleaseInfoKHR
    s(1000076000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceExternalSemaphoreInfo
    s(1000076001, 20, 32, true, &[Same(8, 16, 12)]), // VkExternalSemaphoreProperties
    s(1000077000, 12, 24, true, &[Same(8, 16, 4)]), // VkExportSemaphoreCreateInfo
    s(1000078000, 32, 48, true, &[Same(8, 16, 16), Address(24, 32), Address(28, 40)]), // VkImportSemaphoreWin32HandleInfoKHR
    s(1000078001, 20, 40, true, &[Address(8, 16), Same(12, 24, 4), Address(16, 32)]), // VkExportSemaphoreWin32HandleInfoKHR
    s(1000078002, 24, 48, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4), Address(20, 40)]), // VkD3D12FenceSubmitInfoKHR
    s(1000078003, 24, 32, true, &[Same(8, 16, 12)]), // VkSemaphoreGetWin32HandleInfoKHR
    s(1000079000, 32, 40, true, &[Same(8, 16, 20)]), // VkImportSemaphoreFdInfoKHR
    s(1000079001, 24, 32, true, &[Same(8, 16, 12)]), // VkSemaphoreGetFdInfoKHR
    s(1000080000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePushDescriptorProperties
    s(1000081000, 12, 24, true, &[Same(8, 16, 4)]), // VkCommandBufferInheritanceConditionalRenderingInfoEXT
    s(1000081001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceConditionalRenderingFeaturesEXT
    s(1000081002, 32, 40, true, &[Same(8, 16, 20)]), // VkConditionalRenderingBeginInfoEXT
    s(1000082000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShaderFloat16Int8Features
    s(1000083000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDevice16BitStorageFeatures
    s(1000084000, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 1067, At(8))]), // VkPresentRegionsKHR
    s(1000085000, 56, 72, true, &[Same(8, 16, 8), Structures(16, 24, 1055, At(12)), Same(20, 32, 4), Same(24, 40, 28)]), // VkDescriptorUpdateTemplateCreateInfo
    s(1000087000, 20, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkPipelineViewportWScalingStateCreateInfoNV
    s(1000090000, 64, 72, true, &[Same(8, 16, 56)]), // VkSurfaceCapabilities2EXT
    s(1000091000, 12, 24, true, &[Same(8, 16, 4)]), // VkDisplayPowerInfoEXT
    s(1000091001, 12, 24, true, &[Same(8, 16, 4)]), // VkDeviceEventInfoEXT
    s(1000091002, 12, 24, true, &[Same(8, 16, 4)]), // VkDisplayEventInfoEXT
    s(1000091003, 12, 24, true, &[Same(8, 16, 4)]), // VkSwapchainCounterCreateInfoEXT
    s(1000092000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPresentTimesInfoGOOGLE
    s(1000094000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceSubgroupProperties
    s(1000097000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMultiviewPerViewAttributesPropertiesNVX
    s(1000098000, 20, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkPipelineViewportSwizzleStateCreateInfoNV
    s(1000099000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDiscardRectanglePropertiesEXT
    s(1000099001, 24, 40, true, &[Same(8, 16, 12), Address(20, 32)]), // VkPipelineDiscardRectangleStateCreateInfoEXT
    s(1000101000, 44, 56, true, &[Same(8, 16, 36)]), // VkPhysicalDeviceConservativeRasterizationPropertiesEXT
    s(1000101001, 20, 32, true, &[Same(8, 16, 12)]), // VkPipelineRasterizationConservativeStateCreateInfoEXT
    s(1000102000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDepthClipEnableFeaturesEXT
    s(1000102001, 16, 24, true, &[Same(8, 16, 8)]), // VkPipelineRasterizationDepthClipStateCreateInfoEXT
    s(1000105000, 56, 64, true, &[Same(8, 16, 48)]), // VkHdrMetadataEXT
    s(1000108000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImagelessFramebufferFeatures
    s(1000108001, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 176, At(8))]), // VkFramebufferAttachmentsCreateInfo
    s(1000108002, 36, 48, true, &[Same(8, 16, 24), Address(32, 40)]), // VkFramebufferAttachmentImageInfo
    s(1000108003, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkRenderPassAttachmentBeginInfo
    s(1000109000, 44, 56, true, &[Same(8, 16, 36)]), // VkAttachmentDescription2
    s(1000109001, 20, 32, true, &[Same(8, 16, 12)]), // VkAttachmentReference2
    s(1000109002, 52, 88, true, &[Same(8, 16, 16), Structures(24, 32, 179, At(20)), Same(28, 40, 4), Structures(32, 48, 179, At(28)), Structures(36, 56, 179, At(28)), Structures(40, 64, 179, One), Same(44, 72, 4), Address(48, 80)]), // VkSubpassDescription2
    s(1000109003, 40, 48, true, &[Same(8, 16, 32)]), // VkSubpassDependency2
    s(1000109004, 44, 80, true, &[Same(8, 16, 8), Structures(16, 24, 178, At(12)), Same(20, 32, 4), Structures(24, 40, 180, At(20)), Same(28, 48, 4), Structures(32, 56, 181, At(28)), Same(36, 64, 4), Address(40, 72)]), // VkRenderPassCreateInfo2
    s(1000109005, 12, 24, true, &[Same(8, 16, 4)]), // VkSubpassBeginInfo
    s(1000109006, 8, 16, true, &[]), // VkSubpassEndInfo
    s(1000110000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRelaxedLineRasterizationFeaturesIMG
    s(1000111000, 12, 24, true, &[Same(8, 16, 4)]), // VkSharedPresentSurfaceCapabilitiesKHR
    s(1000112000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceExternalFenceInfo
    s(1000112001, 20, 32, true, &[Same(8, 16, 12)]), // VkExternalFenceProperties
    s(1000113000, 12, 24, true, &[Same(8, 16, 4)]), // VkExportFenceCreateInfo
    s(1000114000, 32, 48, true, &[Same(8, 16, 16), Address(24, 32), Address(28, 40)]), // VkImportFenceWin32HandleInfoKHR
    s(1000114001, 20, 40, true, &[Address(8, 16), Same(12, 24, 4), Address(16, 32)]), // VkExportFenceWin32HandleInfoKHR
    s(1000114002, 24, 32, true, &[Same(8, 16, 12)]), // VkFenceGetWin32HandleInfoKHR
    s(1000115000, 32, 40, true, &[Same(8, 16, 20)]), // VkImportFenceFdInfoKHR
    s(1000115001, 24, 32, true, &[Same(8, 16, 12)]), // VkFenceGetFdInfoKHR
    s(1000116000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDevicePerformanceQueryFeaturesKHR
    s(1000116001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePerformanceQueryPropertiesKHR
    s(1000116002, 20, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkQueryPoolPerformanceCreateInfoKHR
    s(1000116003, 12, 24, true, &[Same(8, 16, 4)]), // VkPerformanceQuerySubmitInfoKHR
    s(1000116004, 24, 32, true, &[Same(8, 16, 16)]), // VkAcquireProfilingLockInfoKHR
    s(1000116005, 36, 48, true, &[Same(8, 16, 28)]), // VkPerformanceCounterKHR
    s(1000116006, 780, 792, true, &[Same(8, 16, 772)]), // VkPerformanceCounterDescriptionKHR
    s(1000117000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePointClippingProperties
    s(1000117001, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkRenderPassInputAttachmentAspectCreateInfo
    s(1000117002, 12, 24, true, &[Same(8, 16, 4)]), // VkImageViewUsageCreateInfo
    s(1000117003, 12, 24, true, &[Same(8, 16, 4)]), // VkPipelineTessellationDomainOriginStateCreateInfo
    s(1000119000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceSurfaceInfo2KHR
    s(1000119001, 60, 72, true, &[Same(8, 16, 52)]), // VkSurfaceCapabilities2KHR
    s(1000119002, 16, 24, true, &[Same(8, 16, 8)]), // VkSurfaceFormat2KHR
    s(1000120000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceVariablePointersFeatures
    s(1000121000, 48, 64, true, &[Inner(8, 16, 1056, 1)]), // VkDisplayProperties2KHR
    s(1000121001, 24, 32, true, &[Same(8, 16, 16)]), // VkDisplayPlaneProperties2KHR
    s(1000121002, 32, 40, true, &[Same(8, 16, 24)]), // VkDisplayModeProperties2KHR
    s(1000121003, 24, 32, true, &[Same(8, 16, 12)]), // VkDisplayPlaneInfo2KHR
    s(1000121004, 76, 88, true, &[Same(8, 16, 68)]), // VkDisplayPlaneCapabilities2KHR
    s(1000127000, 16, 24, true, &[Same(8, 16, 8)]), // VkMemoryDedicatedRequirements
    s(1000127001, 24, 32, true, &[Same(8, 16, 16)]), // VkMemoryDedicatedAllocateInfo
    s(1000128000, 32, 40, true, &[Same(8, 16, 16), Address(24, 32)]), // VkDebugUtilsObjectNameInfoEXT
    s(1000128001, 40, 56, true, &[Same(8, 16, 24), Size(32, 40), Address(36, 48)]), // VkDebugUtilsObjectTagInfoEXT
    s(1000128002, 28, 40, true, &[Address(8, 16), Same(12, 24, 16)]), // VkDebugUtilsLabelEXT
    s(1000128003, 48, 96, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4), Address(20, 40), Same(24, 48, 4), Structures(28, 56, 219, At(24)), Same(32, 64, 4), Structures(36, 72, 219, At(32)), Same(40, 80, 4), Structures(44, 88, 217, At(40))]), // VkDebugUtilsMessengerCallbackDataEXT
    s(1000128004, 28, 48, true, &[Same(8, 16, 12), Address(24, 40)]), // VkDebugUtilsMessengerCreateInfoEXT
    s(1000130000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceSamplerFilterMinmaxProperties
    s(1000130001, 12, 24, true, &[Same(8, 16, 4)]), // VkSamplerReductionModeCreateInfo
    s(1000133000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceGpaFeaturesAMD
    s(1000133001, 40, 48, true, &[Same(8, 16, 24), Address(32, 40)]), // VkPhysicalDeviceGpaPropertiesAMD
    s(1000133002, 72, 88, true, &[Same(8, 16, 24), Address(32, 40), Same(36, 48, 4), Same(40, 56, 32)]), // VkGpaSampleBeginInfoAMD
    s(1000133003, 16, 24, true, &[Same(8, 16, 8)]), // VkGpaSessionCreateInfoAMD
    s(1000133004, 20, 32, true, &[Same(8, 16, 12)]), // VkGpaDeviceClockModeInfoAMD
    s(1000133005, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceGpaProperties2AMD
    s(1000133006, 24, 32, true, &[Same(8, 16, 16)]), // VkGpaDeviceGetClockInfoAMD
    s(1000135000, 32, 40, true, &[Same(8, 16, 24)]), // VkTexelBufferDescriptorInfoEXT
    s(1000135001, 16, 32, true, &[Structures(8, 16, 14, One), Same(12, 24, 4)]), // VkImageDescriptorInfoEXT
    s(1000135002, 16, 32, true, &[Same(8, 16, 4), Choice(8, &[(2, Structures(12, 24, 232, One)), (3, Structures(12, 24, 232, One)), (10, Structures(12, 24, 232, One)), (1000440001, Structures(12, 24, 232, One)), (1000440000, Structures(12, 24, 232, One)), (4, Structures(12, 24, 231, One)), (5, Structures(12, 24, 231, One)), (1000150000, Address(12, 24)), (6, Address(12, 24)), (7, Address(12, 24)), (1000460000, Structures(12, 24, 737, One))])]), // VkResourceDescriptorInfoEXT
    s(1000135003, 40, 48, true, &[Same(8, 16, 32)]), // VkBindHeapInfoEXT
    s(1000135004, 20, 40, true, &[Same(8, 16, 4), Inner(12, 24, 1058, 1)]), // VkPushDataInfoEXT
    s(1000135005, 76, 96, true, &[Same(8, 16, 20), Choice(24, &[(0, Inner(28, 40, 1049, 1)), (1, Inner(28, 40, 1052, 1)), (2, Inner(28, 40, 1051, 1)), (3, Inner(28, 40, 1050, 1)), (4, Same(28, 40, 8)), (5, Same(28, 40, 4)), (6, Same(28, 40, 4)), (7, Same(28, 40, 8)), (8, Inner(28, 40, 1053, 1)), (9, Same(28, 40, 4)), (10, Same(28, 40, 4))])]), // VkDescriptorSetAndBindingMappingEXT
    s(1000135006, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 236, At(8))]), // VkShaderDescriptorSetAndBindingMappingInfoEXT
    s(1000135007, 12, 24, true, &[Structures(8, 16, 1058, One)]), // VkOpaqueCaptureDataCreateInfoEXT
    s(1000135008, 144, 152, true, &[Same(8, 16, 112), Size(120, 128), Same(124, 136, 16)]), // VkPhysicalDeviceDescriptorHeapPropertiesEXT
    s(1000135009, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceDescriptorHeapFeaturesEXT
    s(1000135010, 16, 32, true, &[Structures(8, 16, 234, One), Structures(12, 24, 234, One)]), // VkCommandBufferInheritanceDescriptorHeapInfoEXT
    s(1000135011, 12, 24, true, &[Same(8, 16, 4)]), // VkSamplerCustomBorderColorIndexCreateInfoEXT
    s(1000135012, 16, 24, true, &[Same(8, 16, 8)]), // VkIndirectCommandsLayoutPushDataTokenNV
    s(1000135013, 12, 24, true, &[Same(8, 16, 4)]), // VkSubsampledImageFormatPropertiesEXT
    s(1000135014, 32, 40, true, &[Same(8, 16, 16), Size(24, 32)]), // VkPhysicalDeviceDescriptorHeapTensorPropertiesARM
    s(1000138000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceInlineUniformBlockFeatures
    s(1000138001, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDeviceInlineUniformBlockProperties
    s(1000138002, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkWriteDescriptorSetInlineUniformBlock
    s(1000138003, 12, 24, true, &[Same(8, 16, 4)]), // VkDescriptorPoolInlineUniformBlockCreateInfo
    s(1000141000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceShaderBfloat16FeaturesKHR
    s(1000143000, 28, 40, true, &[Same(8, 16, 16), Address(24, 32)]), // VkSampleLocationsInfoEXT
    s(1000143001, 24, 48, true, &[Same(8, 16, 4), Structures(12, 24, 1046, At(8)), Same(16, 32, 4), Structures(20, 40, 1075, At(16))]), // VkRenderPassSampleLocationsBeginInfoEXT
    s(1000143002, 40, 64, true, &[Same(8, 16, 4), Inner(12, 24, 251, 1)]), // VkPipelineSampleLocationsStateCreateInfoEXT
    s(1000143003, 36, 48, true, &[Same(8, 16, 28)]), // VkPhysicalDeviceSampleLocationsPropertiesEXT
    s(1000143004, 16, 24, true, &[Same(8, 16, 8)]), // VkMultisamplePropertiesEXT
    s(1000145000, 12, 24, true, &[Same(8, 16, 4)]), // VkProtectedSubmitInfo
    s(1000145001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceProtectedMemoryFeatures
    s(1000145002, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceProtectedMemoryProperties
    s(1000145003, 20, 32, true, &[Same(8, 16, 12)]), // VkDeviceQueueInfo2
    s(1000146000, 16, 24, true, &[Same(8, 16, 8)]), // VkBufferMemoryRequirementsInfo2
    s(1000146001, 16, 24, true, &[Same(8, 16, 8)]), // VkImageMemoryRequirementsInfo2
    s(1000146002, 16, 24, true, &[Same(8, 16, 8)]), // VkImageSparseMemoryRequirementsInfo2
    s(1000146003, 32, 40, true, &[Same(8, 16, 24)]), // VkMemoryRequirements2
    s(1000146004, 56, 64, true, &[Same(8, 16, 48)]), // VkSparseImageMemoryRequirements2
    s(1000147000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkImageFormatListCreateInfo
    s(1000148000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceBlendOperationAdvancedFeaturesEXT
    s(1000148001, 32, 40, true, &[Same(8, 16, 24)]), // VkPhysicalDeviceBlendOperationAdvancedPropertiesEXT
    s(1000148002, 20, 32, true, &[Same(8, 16, 12)]), // VkPipelineColorBlendAdvancedStateCreateInfoEXT
    s(1000149000, 20, 32, true, &[Same(8, 16, 12)]), // VkPipelineCoverageToColorStateCreateInfoNV
    s(1000150000, 64, 80, true, &[Same(8, 16, 36), Structures(44, 56, 275, At(40)), Addresses(48, 64, Some(275), At(40)), Same(56, 72, 8)]), // VkAccelerationStructureBuildGeometryInfoKHR
    s(1000150002, 16, 24, true, &[Same(8, 16, 8)]), // VkAccelerationStructureDeviceAddressInfoKHR
    s(1000150003, 24, 32, true, &[Same(8, 16, 16)]), // VkAccelerationStructureGeometryAabbsDataKHR
    s(1000150004, 24, 32, true, &[Same(8, 16, 16)]), // VkAccelerationStructureGeometryInstancesDataKHR
    s(1000150005, 56, 64, true, &[Same(8, 16, 48)]), // VkAccelerationStructureGeometryTrianglesDataKHR
    s(1000150006, 80, 96, true, &[Same(8, 16, 4), Choice(8, &[(0, Inner(16, 24, 274, 1)), (1, Inner(16, 24, 272, 1)), (2, Inner(16, 24, 273, 1))]), Same(72, 88, 4)]), // VkAccelerationStructureGeometryKHR
    s(1000150007, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkWriteDescriptorSetAccelerationStructureKHR
    s(1000150009, 12, 24, true, &[Address(8, 16)]), // VkAccelerationStructureVersionInfoKHR
    s(1000150010, 32, 40, true, &[Same(8, 16, 20)]), // VkCopyAccelerationStructureInfoKHR
    s(1000150011, 32, 40, true, &[Same(8, 16, 20)]), // VkCopyAccelerationStructureToMemoryInfoKHR
    s(1000150012, 32, 40, true, &[Same(8, 16, 20)]), // VkCopyMemoryToAccelerationStructureInfoKHR
    s(1000150013, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDeviceAccelerationStructureFeaturesKHR
    s(1000150014, 56, 64, true, &[Same(8, 16, 44)]), // VkPhysicalDeviceAccelerationStructurePropertiesKHR
    s(1000150015, 72, 104, true, &[Same(8, 16, 8), Structures(16, 24, 17, At(12)), Same(20, 32, 4), Structures(24, 40, 284, At(20)), Same(28, 48, 4), Structures(32, 56, 516, One), Structures(36, 64, 286, One), Structures(40, 72, 26, One), Same(48, 80, 20)]), // VkRayTracingPipelineCreateInfoKHR
    s(1000150016, 32, 48, true, &[Same(8, 16, 20), Address(28, 40)]), // VkRayTracingShaderGroupCreateInfoKHR
    s(1000150017, 56, 64, true, &[Same(8, 16, 48)]), // VkAccelerationStructureCreateInfoKHR
    s(1000150018, 16, 24, true, &[Same(8, 16, 8)]), // VkRayTracingPipelineInterfaceCreateInfoKHR
    s(1000150020, 32, 40, true, &[Same(8, 16, 24)]), // VkAccelerationStructureBuildSizesInfoKHR
    s(1000152000, 28, 40, true, &[Same(8, 16, 16), Address(24, 32)]), // VkPipelineCoverageModulationStateCreateInfoNV
    s(1000154000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderSMBuiltinsFeaturesNV
    s(1000154001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShaderSMBuiltinsPropertiesNV
    s(1000156000, 52, 64, true, &[Same(8, 16, 44)]), // VkSamplerYcbcrConversionCreateInfo
    s(1000156001, 16, 24, true, &[Same(8, 16, 8)]), // VkSamplerYcbcrConversionInfo
    s(1000156002, 12, 24, true, &[Same(8, 16, 4)]), // VkBindImagePlaneMemoryInfo
    s(1000156003, 12, 24, true, &[Same(8, 16, 4)]), // VkImagePlaneMemoryRequirementsInfo
    s(1000156004, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceSamplerYcbcrConversionFeatures
    s(1000156005, 12, 24, true, &[Same(8, 16, 4)]), // VkSamplerYcbcrConversionImageFormatProperties
    s(1000157000, 32, 40, true, &[Same(8, 16, 24)]), // VkBindBufferMemoryInfo
    s(1000157001, 32, 40, true, &[Same(8, 16, 24)]), // VkBindImageMemoryInfo
    s(1000158000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkDrmFormatModifierPropertiesListEXT
    s(1000158002, 32, 40, true, &[Same(8, 16, 16), Address(24, 32)]), // VkPhysicalDeviceImageDrmFormatModifierInfoEXT
    s(1000158003, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkImageDrmFormatModifierListCreateInfoEXT
    s(1000158004, 24, 40, true, &[Same(8, 16, 12), Address(20, 32)]), // VkImageDrmFormatModifierExplicitCreateInfoEXT
    s(1000158005, 16, 24, true, &[Same(8, 16, 8)]), // VkImageDrmFormatModifierPropertiesEXT
    s(1000158006, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkDrmFormatModifierPropertiesList2EXT
    s(1000160000, 20, 40, true, &[Same(8, 16, 4), Size(12, 24), Address(16, 32)]), // VkValidationCacheCreateInfoEXT
    s(1000160001, 16, 24, true, &[Same(8, 16, 8)]), // VkShaderModuleValidationCacheCreateInfoEXT
    s(1000161000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkDescriptorSetLayoutBindingFlagsCreateInfo
    s(1000161001, 88, 96, true, &[Same(8, 16, 80)]), // VkPhysicalDeviceDescriptorIndexingFeatures
    s(1000161002, 100, 112, true, &[Same(8, 16, 92)]), // VkPhysicalDeviceDescriptorIndexingProperties
    s(1000161003, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkDescriptorSetVariableDescriptorCountAllocateInfo
    s(1000161004, 12, 24, true, &[Same(8, 16, 4)]), // VkDescriptorSetVariableDescriptorCountLayoutSupport
    s(1000164000, 20, 32, true, &[Same(8, 16, 8), Structures(16, 24, 1068, At(12))]), // VkPipelineViewportShadingRateImageStateCreateInfoNV
    s(1000164001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShadingRateImageFeaturesNV
    s(1000164002, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceShadingRateImagePropertiesNV
    s(1000164005, 20, 32, true, &[Same(8, 16, 8), Structures(16, 24, 1048, At(12))]), // VkPipelineViewportCoarseSampleOrderStateCreateInfoNV
    s(1000165000, 56, 80, true, &[Same(8, 16, 8), Structures(16, 24, 17, At(12)), Same(20, 32, 4), Structures(24, 40, 325, At(20)), Same(28, 48, 4), Same(32, 56, 20)]), // VkRayTracingPipelineCreateInfoNV
    s(1000165001, 48, 64, true, &[Same(8, 16, 8), Inner(16, 24, 326, 1)]), // VkAccelerationStructureCreateInfoNV
    s(1000165003, 144, 168, true, &[Same(8, 16, 4), Inner(16, 24, 1057, 1), Same(136, 160, 4)]), // VkGeometryNV
    s(1000165004, 88, 96, true, &[Same(8, 16, 80)]), // VkGeometryTrianglesNV
    s(1000165005, 32, 40, true, &[Same(8, 16, 24)]), // VkGeometryAABBNV
    s(1000165006, 40, 56, true, &[Same(8, 16, 28), Address(36, 48)]), // VkBindAccelerationStructureMemoryInfoNV
    s(1000165007, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkWriteDescriptorSetAccelerationStructureNV
    s(1000165008, 24, 32, true, &[Same(8, 16, 16)]), // VkAccelerationStructureMemoryRequirementsInfoNV
    s(1000165009, 56, 64, true, &[Same(8, 16, 44)]), // VkPhysicalDeviceRayTracingPropertiesNV
    s(1000165011, 28, 40, true, &[Same(8, 16, 20)]), // VkRayTracingShaderGroupCreateInfoNV
    s(1000165012, 28, 40, true, &[Same(8, 16, 16), Structures(24, 32, 318, At(20))]), // VkAccelerationStructureInfoNV
    s(1000166000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRepresentativeFragmentTestFeaturesNV
    s(1000166001, 12, 24, true, &[Same(8, 16, 4)]), // VkPipelineRepresentativeFragmentTestStateCreateInfoNV
    s(1000168000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceMaintenance3Properties
    s(1000168001, 12, 24, true, &[Same(8, 16, 4)]), // VkDescriptorSetLayoutSupport
    s(1000170000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImageViewImageFormatInfoEXT
    s(1000170001, 16, 24, true, &[Same(8, 16, 8)]), // VkFilterCubicImageViewImageFormatPropertiesEXT
    s(1000172000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCooperativeMatrixConversionFeaturesQCOM
    s(1000173000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceElapsedTimerQueryFeaturesQCOM
    s(1000174000, 12, 24, true, &[Same(8, 16, 4)]), // VkDeviceQueueGlobalPriorityCreateInfo
    s(1000175000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderSubgroupExtendedTypesFeatures
    s(1000177000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDevice8BitStorageFeatures
    s(1000178000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkImportMemoryHostPointerInfoEXT
    s(1000178001, 12, 24, true, &[Same(8, 16, 4)]), // VkMemoryHostPointerPropertiesEXT
    s(1000178002, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceExternalMemoryHostPropertiesEXT
    s(1000180000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShaderAtomicInt64Features
    s(1000181000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShaderClockFeaturesKHR
    s(1000183000, 12, 24, true, &[Same(8, 16, 4)]), // VkPipelineCompilerControlCreateInfoAMD
    s(1000184000, 12, 24, true, &[Same(8, 16, 4)]), // VkCalibratedTimestampInfoKHR
    s(1000185000, 64, 72, true, &[Same(8, 16, 56)]), // VkPhysicalDeviceShaderCorePropertiesAMD
    s(1000189000, 12, 24, true, &[Same(8, 16, 4)]), // VkDeviceMemoryOverallocationCreateInfoAMD
    s(1000190000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceVertexAttributeDivisorPropertiesEXT
    s(1000190001, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPipelineVertexInputDivisorStateCreateInfo
    s(1000190002, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceVertexAttributeDivisorFeatures
    s(1000192000, 20, 40, true, &[Address(8, 16), Same(12, 24, 4), Address(16, 32)]), // VkPipelineCreationFeedbackCreateInfo
    s(1000196000, 528, 536, true, &[Same(8, 16, 520)]), // VkPhysicalDeviceDriverProperties
    s(1000197000, 76, 88, true, &[Same(8, 16, 68)]), // VkPhysicalDeviceFloatControlsProperties
    s(1000199000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceDepthStencilResolveProperties
    s(1000199001, 20, 32, true, &[Same(8, 16, 8), Structures(16, 24, 179, One)]), // VkSubpassDescriptionDepthStencilResolve
    s(1000201000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceComputeShaderDerivativesFeaturesKHR
    s(1000202000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceMeshShaderFeaturesNV
    s(1000202001, 76, 88, true, &[Same(8, 16, 68)]), // VkPhysicalDeviceMeshShaderPropertiesNV
    s(1000203000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceFragmentShaderBarycentricFeaturesKHR
    s(1000204000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderImageFootprintFeaturesNV
    s(1000205000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPipelineViewportExclusiveScissorStateCreateInfoNV
    s(1000205002, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceExclusiveScissorFeaturesNV
    s(1000206000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkCheckpointDataNV
    s(1000206001, 12, 24, true, &[Same(8, 16, 4)]), // VkQueueFamilyCheckpointPropertiesNV
    s(1000207000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceTimelineSemaphoreFeatures
    s(1000207001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceTimelineSemaphoreProperties
    s(1000207002, 24, 32, true, &[Same(8, 16, 16)]), // VkSemaphoreTypeCreateInfo
    s(1000207003, 24, 48, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4), Address(20, 40)]), // VkTimelineSemaphoreSubmitInfo
    s(1000207004, 24, 40, true, &[Same(8, 16, 8), Address(16, 24), Address(20, 32)]), // VkSemaphoreWaitInfo
    s(1000207005, 24, 32, true, &[Same(8, 16, 16)]), // VkSemaphoreSignalInfo
    s(1000208000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDevicePresentTimingFeaturesEXT
    s(1000208001, 24, 32, true, &[Same(8, 16, 16)]), // VkSwapchainTimingPropertiesEXT
    s(1000208002, 20, 40, true, &[Same(8, 16, 4), Address(12, 24), Address(16, 32)]), // VkSwapchainTimeDomainPropertiesEXT
    s(1000208003, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 374, At(8))]), // VkPresentTimingsInfoEXT
    s(1000208004, 40, 48, true, &[Same(8, 16, 32)]), // VkPresentTimingInfoEXT
    s(1000208005, 24, 32, true, &[Same(8, 16, 16)]), // VkPastPresentationTimingInfoEXT
    s(1000208006, 32, 48, true, &[Same(8, 16, 20), Structures(28, 40, 377, At(24))]), // VkPastPresentationTimingPropertiesEXT
    s(1000208007, 56, 72, true, &[Same(8, 16, 20), Address(28, 40), Same(32, 48, 20)]), // VkPastPresentationTimingEXT
    s(1000208008, 24, 32, true, &[Same(8, 16, 16)]), // VkPresentTimingSurfaceCapabilitiesEXT
    s(1000208009, 32, 40, true, &[Same(8, 16, 24)]), // VkSwapchainCalibratedTimestampInfoEXT
    s(1000209000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderIntegerFunctions2FeaturesINTEL
    s(1000210000, 12, 24, true, &[Same(8, 16, 4)]), // VkQueryPoolPerformanceQueryCreateInfoINTEL
    s(1000210001, 12, 24, true, &[Address(8, 16)]), // VkInitializePerformanceApiInfoINTEL
    s(1000210002, 16, 24, true, &[Same(8, 16, 8)]), // VkPerformanceMarkerInfoINTEL
    s(1000210003, 12, 24, true, &[Same(8, 16, 4)]), // VkPerformanceStreamMarkerInfoINTEL
    s(1000210004, 24, 32, true, &[Same(8, 16, 16)]), // VkPerformanceOverrideInfoINTEL
    s(1000210005, 12, 24, true, &[Same(8, 16, 4)]), // VkPerformanceConfigurationAcquireInfoINTEL
    s(1000211000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceVulkanMemoryModelFeatures
    s(1000212000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDevicePCIBusInfoPropertiesEXT
    s(1000213000, 12, 24, true, &[Same(8, 16, 4)]), // VkDisplayNativeHdrSurfaceCapabilitiesAMD
    s(1000213001, 12, 24, true, &[Same(8, 16, 4)]), // VkSwapchainDisplayNativeHdrCreateInfoAMD
    s(1000215000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderTerminateInvocationFeatures
    s(1000218000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceFragmentDensityMapFeaturesEXT
    s(1000218001, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDeviceFragmentDensityMapPropertiesEXT
    s(1000218002, 16, 24, true, &[Same(8, 16, 8)]), // VkRenderPassFragmentDensityMapCreateInfoEXT
    s(1000221000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceScalarBlockLayoutFeatures
    s(1000225000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceSubgroupSizeControlProperties
    s(1000225001, 12, 24, true, &[Same(8, 16, 4)]), // VkPipelineShaderStageRequiredSubgroupSizeCreateInfo
    s(1000225002, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceSubgroupSizeControlFeatures
    s(1000226000, 20, 32, true, &[Structures(8, 16, 179, One), Same(12, 24, 8)]), // VkFragmentShadingRateAttachmentInfoKHR
    s(1000226001, 24, 32, true, &[Same(8, 16, 16)]), // VkPipelineFragmentShadingRateStateCreateInfoKHR
    s(1000226002, 88, 96, true, &[Same(8, 16, 80)]), // VkPhysicalDeviceFragmentShadingRatePropertiesKHR
    s(1000226003, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceFragmentShadingRateFeaturesKHR
    s(1000226004, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceFragmentShadingRateKHR
    s(1000227000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShaderCoreProperties2AMD
    s(1000229000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCoherentMemoryFeaturesAMD
    s(1000231000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderConstantDataFeaturesKHR
    s(1000232000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDynamicRenderingLocalReadFeatures
    s(1000232001, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkRenderingAttachmentLocationInfo
    s(1000232002, 24, 48, true, &[Same(8, 16, 4), Address(12, 24), Address(16, 32), Address(20, 40)]), // VkRenderingInputAttachmentIndexInfo
    s(1000233000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderAbortFeaturesKHR
    s(1000233001, 24, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkDeviceFaultShaderAbortMessageInfoKHR
    s(1000233002, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShaderAbortPropertiesKHR
    s(1000234000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShaderImageAtomicInt64FeaturesEXT
    s(1000235000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderQuadControlFeaturesKHR
    s(1000237000, 264, 272, true, &[Same(8, 16, 256)]), // VkPhysicalDeviceMemoryBudgetPropertiesEXT
    s(1000238000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMemoryPriorityFeaturesEXT
    s(1000238001, 12, 24, true, &[Same(8, 16, 4)]), // VkMemoryPriorityAllocateInfoEXT
    s(1000239000, 12, 24, true, &[Same(8, 16, 4)]), // VkSurfaceProtectedCapabilitiesKHR
    s(1000240000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDedicatedAllocationImageAliasingFeaturesNV
    s(1000241000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceSeparateDepthStencilLayoutsFeatures
    s(1000241001, 12, 24, true, &[Same(8, 16, 4)]), // VkAttachmentReferenceStencilLayout
    s(1000241002, 16, 24, true, &[Same(8, 16, 8)]), // VkAttachmentDescriptionStencilLayout
    s(1000244000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceBufferDeviceAddressFeaturesEXT
    s(1000244001, 16, 24, true, &[Same(8, 16, 8)]), // VkBufferDeviceAddressInfo
    s(1000244002, 16, 24, true, &[Same(8, 16, 8)]), // VkBufferDeviceAddressCreateInfoEXT
    s(1000245000, 1036, 1048, true, &[Same(8, 16, 1028)]), // VkPhysicalDeviceToolProperties
    s(1000246000, 12, 24, true, &[Same(8, 16, 4)]), // VkImageStencilUsageCreateInfo
    s(1000247000, 24, 48, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4), Address(20, 40)]), // VkValidationFeaturesEXT
    s(1000248000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePresentWaitFeaturesKHR
    s(1000249000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceCooperativeMatrixFeaturesNV
    s(1000249001, 40, 48, true, &[Same(8, 16, 32)]), // VkCooperativeMatrixPropertiesNV
    s(1000249002, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCooperativeMatrixPropertiesNV
    s(1000250000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCoverageReductionModeFeaturesNV
    s(1000250001, 16, 24, true, &[Same(8, 16, 8)]), // VkPipelineCoverageReductionStateCreateInfoNV
    s(1000250002, 24, 32, true, &[Same(8, 16, 16)]), // VkFramebufferMixedSamplesCombinationNV
    s(1000251000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceFragmentShaderInterlockFeaturesEXT
    s(1000252000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceYcbcrImageArraysFeaturesEXT
    s(1000253000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceUniformBufferStandardLayoutFeatures
    s(1000254000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceProvokingVertexFeaturesEXT
    s(1000254001, 12, 24, true, &[Same(8, 16, 4)]), // VkPipelineRasterizationProvokingVertexStateCreateInfoEXT
    s(1000254002, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceProvokingVertexPropertiesEXT
    s(1000255000, 12, 24, true, &[Same(8, 16, 4)]), // VkSurfaceFullScreenExclusiveInfoEXT
    s(1000255001, 12, 24, true, &[Address(8, 16)]), // VkSurfaceFullScreenExclusiveWin32InfoEXT
    s(1000255002, 12, 24, true, &[Same(8, 16, 4)]), // VkSurfaceCapabilitiesFullScreenExclusiveEXT
    s(1000256000, 12, 24, true, &[Same(8, 16, 4)]), // VkHeadlessSurfaceCreateInfoEXT
    s(1000257000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceBufferDeviceAddressFeatures
    s(1000257002, 16, 24, true, &[Same(8, 16, 8)]), // VkBufferOpaqueCaptureAddressCreateInfo
    s(1000257003, 16, 24, true, &[Same(8, 16, 8)]), // VkMemoryOpaqueCaptureAddressAllocateInfo
    s(1000257004, 16, 24, true, &[Same(8, 16, 8)]), // VkDeviceMemoryOpaqueCaptureAddressInfo
    s(1000259000, 32, 40, true, &[Same(8, 16, 24)]), // VkPhysicalDeviceLineRasterizationFeatures
    s(1000259001, 24, 32, true, &[Same(8, 16, 14)]), // VkPipelineRasterizationLineStateCreateInfo
    s(1000259002, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceLineRasterizationProperties
    s(1000260000, 56, 64, true, &[Same(8, 16, 48)]), // VkPhysicalDeviceShaderAtomicFloatFeaturesEXT
    s(1000261000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceHostQueryResetFeatures
    s(1000265000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceIndexTypeUint8Features
    s(1000267000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceExtendedDynamicStateFeaturesEXT
    s(1000269000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePipelineExecutablePropertiesFeaturesKHR
    s(1000269001, 16, 24, true, &[Same(8, 16, 8)]), // VkPipelineInfoKHR
    s(1000269002, 528, 536, true, &[Same(8, 16, 520)]), // VkPipelineExecutablePropertiesKHR
    s(1000269003, 24, 32, true, &[Same(8, 16, 12)]), // VkPipelineExecutableInfoKHR
    s(1000269004, 536, 544, true, &[Same(8, 16, 528)]), // VkPipelineExecutableStatisticKHR
    s(1000269005, 532, 552, true, &[Same(8, 16, 516), Size(524, 536), Address(528, 544)]), // VkPipelineExecutableInternalRepresentationKHR
    s(1000270000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceHostImageCopyFeatures
    s(1000270001, 44, 72, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 4), Address(20, 40), Same(24, 48, 20)]), // VkPhysicalDeviceHostImageCopyProperties
    s(1000270002, 60, 72, true, &[Address(8, 16), Same(12, 24, 48)]), // VkMemoryToImageCopy
    s(1000270003, 60, 72, true, &[Address(8, 16), Same(12, 24, 48)]), // VkImageToMemoryCopy
    s(1000270004, 40, 48, true, &[Same(8, 16, 24), Structures(32, 40, 466, At(28))]), // VkCopyImageToMemoryInfo
    s(1000270005, 40, 48, true, &[Same(8, 16, 24), Structures(32, 40, 465, At(28))]), // VkCopyMemoryToImageInfo
    s(1000270006, 48, 56, true, &[Same(8, 16, 36)]), // VkHostImageLayoutTransitionInfo
    s(1000270007, 56, 64, true, &[Same(8, 16, 40), Structures(48, 56, 610, At(44))]), // VkCopyImageToImageInfo
    s(1000270008, 16, 24, true, &[Same(8, 16, 8)]), // VkSubresourceHostMemcpySize
    s(1000270009, 16, 24, true, &[Same(8, 16, 8)]), // VkHostImageCopyDevicePerformanceQuery
    s(1000271000, 40, 48, true, &[Same(8, 16, 32)]), // VkMemoryMapInfo
    s(1000271001, 24, 32, true, &[Same(8, 16, 16)]), // VkMemoryUnmapInfo
    s(1000272000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceMapMemoryPlacedFeaturesEXT
    s(1000272001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceMapMemoryPlacedPropertiesEXT
    s(1000272002, 12, 24, true, &[Address(8, 16)]), // VkMemoryMapPlacedInfoEXT
    s(1000273000, 56, 64, true, &[Same(8, 16, 48)]), // VkPhysicalDeviceShaderAtomicFloat2FeaturesEXT
    s(1000274000, 12, 24, true, &[Same(8, 16, 4)]), // VkSurfacePresentModeKHR
    s(1000274001, 36, 48, true, &[Same(8, 16, 28)]), // VkSurfacePresentScalingCapabilitiesKHR
    s(1000274002, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkSurfacePresentModeCompatibilityKHR
    s(1000275000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceSwapchainMaintenance1FeaturesKHR
    s(1000275001, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkSwapchainPresentFenceInfoKHR
    s(1000275002, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkSwapchainPresentModesCreateInfoKHR
    s(1000275003, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkSwapchainPresentModeInfoKHR
    s(1000275004, 20, 32, true, &[Same(8, 16, 12)]), // VkSwapchainPresentScalingCreateInfoKHR
    s(1000275005, 24, 40, true, &[Same(8, 16, 12), Address(20, 32)]), // VkReleaseSwapchainImagesInfoKHR
    s(1000276000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderDemoteToHelperInvocationFeatures
    s(1000277000, 44, 56, true, &[Same(8, 16, 36)]), // VkPhysicalDeviceDeviceGeneratedCommandsPropertiesNV
    s(1000277001, 24, 48, true, &[Same(8, 16, 4), Structures(12, 24, 17, At(8)), Structures(16, 32, 18, One), Structures(20, 40, 20, One)]), // VkGraphicsShaderGroupCreateInfoNV
    s(1000277002, 24, 48, true, &[Same(8, 16, 4), Structures(12, 24, 490, At(8)), Same(16, 32, 4), Address(20, 40)]), // VkGraphicsPipelineShaderGroupsCreateInfoNV
    s(1000277003, 72, 88, true, &[Same(8, 16, 52), Address(60, 72), Address(64, 80)]), // VkIndirectCommandsLayoutTokenNV
    s(1000277004, 32, 56, true, &[Same(8, 16, 12), Structures(20, 32, 492, At(16)), Same(24, 40, 4), Address(28, 48)]), // VkIndirectCommandsLayoutCreateInfoNV
    s(1000277005, 104, 120, true, &[Same(8, 16, 28), Address(36, 48), Same(40, 56, 64)]), // VkGeneratedCommandsInfoNV
    s(1000277006, 40, 48, true, &[Same(8, 16, 28)]), // VkGeneratedCommandsMemoryRequirementsInfoNV
    s(1000277007, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDeviceGeneratedCommandsFeaturesNV
    s(1000278000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceInheritedViewportScissorFeaturesNV
    s(1000278001, 20, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkCommandBufferInheritanceViewportScissorInfoNV
    s(1000280000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderIntegerDotProductFeatures
    s(1000280001, 128, 136, true, &[Same(8, 16, 120)]), // VkPhysicalDeviceShaderIntegerDotProductProperties
    s(1000281000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceTexelBufferAlignmentFeaturesEXT
    s(1000281001, 40, 48, true, &[Same(8, 16, 28)]), // VkPhysicalDeviceTexelBufferAlignmentProperties
    s(1000282000, 28, 40, true, &[Same(8, 16, 20)]), // VkCommandBufferInheritanceRenderPassTransformInfoQCOM
    s(1000282001, 12, 24, true, &[Same(8, 16, 4)]), // VkRenderPassTransformBeginInfoQCOM
    s(1000283000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceDepthBiasControlFeaturesEXT
    s(1000283001, 20, 32, true, &[Same(8, 16, 12)]), // VkDepthBiasInfoEXT
    s(1000283002, 16, 24, true, &[Same(8, 16, 8)]), // VkDepthBiasRepresentationInfoEXT
    s(1000284000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDeviceMemoryReportFeaturesEXT
    s(1000284001, 20, 40, true, &[Same(8, 16, 4), Address(16, 32)]), // VkDeviceDeviceMemoryReportCreateInfoEXT
    s(1000286000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceRobustness2FeaturesKHR
    s(1000286001, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceRobustness2PropertiesKHR
    s(1000287000, 28, 40, true, &[Same(8, 16, 20)]), // VkSamplerCustomBorderColorCreateInfoEXT
    s(1000287001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCustomBorderColorPropertiesEXT
    s(1000287002, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceCustomBorderColorFeaturesEXT
    s(1000288000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceTextureCompressionASTC3DFeaturesEXT
    s(1000290000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPipelineLibraryCreateInfoKHR
    s(1000292000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePresentBarrierFeaturesNV
    s(1000292001, 12, 24, true, &[Same(8, 16, 4)]), // VkSurfaceCapabilitiesPresentBarrierNV
    s(1000292002, 12, 24, true, &[Same(8, 16, 4)]), // VkSwapchainPresentBarrierCreateInfoNV
    s(1000294000, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPresentIdKHR
    s(1000294001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePresentIdFeaturesKHR
    s(1000295000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePrivateDataFeatures
    s(1000295001, 12, 24, true, &[Same(8, 16, 4)]), // VkDevicePrivateDataCreateInfo
    s(1000295002, 12, 24, true, &[Same(8, 16, 4)]), // VkPrivateDataSlotCreateInfo
    s(1000297000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePipelineCreationCacheControlFeatures
    s(1000300000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDiagnosticsConfigFeaturesNV
    s(1000300001, 12, 24, true, &[Same(8, 16, 4)]), // VkDeviceDiagnosticsConfigCreateInfoNV
    s(1000302000, 16, 24, true, &[Same(8, 16, 8)]), // VkPerfHintInfoQCOM
    s(1000302001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceQueuePerfHintFeaturesQCOM
    s(1000302002, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceQueuePerfHintPropertiesQCOM
    s(1000303000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceImageProcessing3FeaturesQCOM
    s(1000304000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderMultipleWaitQueuesFeaturesQCOM
    s(1000304001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderMultipleWaitQueuesPropertiesQCOM
    s(1000305000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderSplitBarrierFeaturesEXT
    s(1000305001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderSplitBarrierPropertiesEXT
    s(1000309000, 64, 72, true, &[Same(8, 16, 56)]), // VkPhysicalDeviceTileShadingFeaturesQCOM
    s(1000309001, 32, 40, true, &[Same(8, 16, 24)]), // VkPhysicalDeviceTileShadingPropertiesQCOM
    s(1000309002, 20, 32, true, &[Same(8, 16, 12)]), // VkRenderPassTileShadingCreateInfoQCOM
    s(1000309003, 8, 16, true, &[]), // VkPerTileBeginInfoQCOM
    s(1000309004, 8, 16, true, &[]), // VkPerTileEndInfoQCOM
    s(1000309005, 8, 16, true, &[]), // VkDispatchTileInfoQCOM
    s(1000310000, 12, 24, true, &[Address(8, 16)]), // VkQueryLowLatencySupportNV
    s(1000314000, 40, 48, true, &[Same(8, 16, 32)]), // VkMemoryBarrier2
    s(1000314001, 72, 80, true, &[Same(8, 16, 64)]), // VkBufferMemoryBarrier2
    s(1000314002, 88, 96, true, &[Same(8, 16, 76)]), // VkImageMemoryBarrier2
    s(1000314003, 36, 64, true, &[Same(8, 16, 8), Structures(16, 24, 543, At(12)), Same(20, 32, 4), Structures(24, 40, 544, At(20)), Same(28, 48, 4), Structures(32, 56, 545, At(28))]), // VkDependencyInfo
    s(1000314004, 36, 64, true, &[Same(8, 16, 8), Structures(16, 24, 548, At(12)), Same(20, 32, 4), Structures(24, 40, 549, At(20)), Same(28, 48, 4), Structures(32, 56, 548, At(28))]), // VkSubmitInfo2
    s(1000314005, 40, 48, true, &[Same(8, 16, 28)]), // VkSemaphoreSubmitInfo
    s(1000314006, 16, 32, true, &[Object(8, 16, 1), Same(12, 24, 4)]), // VkCommandBufferSubmitInfo
    s(1000314007, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceSynchronization2Features
    s(1000314008, 16, 24, true, &[Same(8, 16, 8)]), // VkQueueFamilyCheckpointProperties2NV
    s(1000314009, 24, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkCheckpointData2NV
    s(1000316000, 168, 256, true, &[Same(8, 16, 44), Size(52, 64), Size(56, 72), Size(60, 80), Size(64, 88), Size(68, 96), Size(72, 104), Size(76, 112), Size(80, 120), Size(84, 128), Size(88, 136), Size(92, 144), Size(96, 152), Size(100, 160), Size(104, 168), Size(108, 176), Size(112, 184), Size(116, 192), Size(120, 200), Size(124, 208), Same(128, 216, 40)]), // VkPhysicalDeviceDescriptorBufferPropertiesEXT
    s(1000316001, 12, 24, true, &[Size(8, 16)]), // VkPhysicalDeviceDescriptorBufferDensityMapPropertiesEXT
    s(1000316002, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceDescriptorBufferFeaturesEXT
    s(1000316003, 32, 40, true, &[Same(8, 16, 20)]), // VkDescriptorAddressInfoEXT
    s(1000316004, 24, 32, true, &[Same(8, 16, 4), Choice(8, &[(0, Address(16, 24)), (1, Address(16, 24)), (10, Address(16, 24)), (2, Address(16, 24)), (3, Address(16, 24)), (4, Structures(16, 24, 556, One)), (5, Structures(16, 24, 556, One)), (6, Structures(16, 24, 556, One)), (7, Structures(16, 24, 556, One)), (1000150000, Same(16, 24, 8)), (1000165000, Same(16, 24, 8))])]), // VkDescriptorGetInfoEXT
    s(1000316005, 16, 24, true, &[Same(8, 16, 8)]), // VkBufferCaptureDescriptorDataInfoEXT
    s(1000316006, 16, 24, true, &[Same(8, 16, 8)]), // VkImageCaptureDescriptorDataInfoEXT
    s(1000316007, 16, 24, true, &[Same(8, 16, 8)]), // VkImageViewCaptureDescriptorDataInfoEXT
    s(1000316008, 16, 24, true, &[Same(8, 16, 8)]), // VkSamplerCaptureDescriptorDataInfoEXT
    s(1000316009, 24, 32, true, &[Same(8, 16, 16)]), // VkAccelerationStructureCaptureDescriptorDataInfoEXT
    s(1000316010, 12, 24, true, &[Address(8, 16)]), // VkOpaqueCaptureDescriptorDataCreateInfoEXT
    s(1000316011, 24, 32, true, &[Same(8, 16, 12)]), // VkDescriptorBufferBindingInfoEXT
    s(1000316012, 16, 24, true, &[Same(8, 16, 8)]), // VkDescriptorBufferBindingPushDescriptorBufferHandleEXT
    s(1000318000, 56, 64, true, &[Same(8, 16, 44)]), // VkDeviceMemoryCopyKHR
    s(1000318001, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 566, At(8))]), // VkCopyDeviceMemoryInfoKHR
    s(1000318002, 80, 88, true, &[Same(8, 16, 72)]), // VkDeviceMemoryImageCopyKHR
    s(1000318003, 24, 40, true, &[Same(8, 16, 12), Structures(20, 32, 568, At(16))]), // VkCopyDeviceMemoryImageInfoKHR
    s(1000318004, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 571, At(8))]), // VkMemoryRangeBarriersInfoKHR
    s(1000318005, 72, 80, true, &[Same(8, 16, 60)]), // VkMemoryRangeBarrierKHR
    s(1000318006, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDeviceAddressCommandsFeaturesKHR
    s(1000318007, 32, 40, true, &[Same(8, 16, 24)]), // VkBindIndexBuffer3InfoKHR
    s(1000318008, 48, 56, true, &[Same(8, 16, 36)]), // VkBindVertexBuffer3InfoKHR
    s(1000318009, 40, 48, true, &[Same(8, 16, 32)]), // VkDrawIndirect2InfoKHR
    s(1000318010, 64, 72, true, &[Same(8, 16, 56)]), // VkDrawIndirectCount2InfoKHR
    s(1000318011, 32, 40, true, &[Same(8, 16, 20)]), // VkDispatchIndirect2InfoKHR
    s(1000318012, 32, 40, true, &[Same(8, 16, 24)]), // VkConditionalRenderingBeginInfo2EXT
    s(1000318013, 32, 40, true, &[Same(8, 16, 20)]), // VkBindTransformFeedbackBuffer2InfoEXT
    s(1000318014, 40, 48, true, &[Same(8, 16, 32)]), // VkMemoryMarkerInfoAMD
    s(1000318015, 40, 48, true, &[Same(8, 16, 32)]), // VkAccelerationStructureCreateInfo2KHR
    s(1000320000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceGraphicsPipelineLibraryFeaturesEXT
    s(1000320001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceGraphicsPipelineLibraryPropertiesEXT
    s(1000320002, 12, 24, true, &[Same(8, 16, 4)]), // VkGraphicsPipelineLibraryCreateInfoEXT
    s(1000321000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderEarlyAndLateFragmentTestsFeaturesAMD
    s(1000322000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceFragmentShaderBarycentricPropertiesKHR
    s(1000323000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderSubgroupUniformControlFlowFeaturesKHR
    s(1000325000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceZeroInitializeWorkgroupMemoryFeatures
    s(1000326000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceFragmentShadingRateEnumsPropertiesNV
    s(1000326001, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceFragmentShadingRateEnumsFeaturesNV
    s(1000326002, 24, 32, true, &[Same(8, 16, 16)]), // VkPipelineFragmentShadingRateEnumStateCreateInfoNV
    s(1000327000, 16, 24, true, &[Same(8, 16, 8)]), // VkAccelerationStructureGeometryMotionTrianglesDataNV
    s(1000327001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceRayTracingMotionBlurFeaturesNV
    s(1000327002, 16, 24, true, &[Same(8, 16, 8)]), // VkAccelerationStructureMotionInfoNV
    s(1000328000, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDeviceMeshShaderFeaturesEXT
    s(1000328001, 152, 160, true, &[Same(8, 16, 144)]), // VkPhysicalDeviceMeshShaderPropertiesEXT
    s(1000330000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceYcbcr2Plane444FormatsFeaturesEXT
    s(1000332000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceFragmentDensityMap2FeaturesEXT
    s(1000332001, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceFragmentDensityMap2PropertiesEXT
    s(1000333000, 12, 24, true, &[Same(8, 16, 4)]), // VkCopyCommandTransformInfoQCOM
    s(1000335000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImageRobustnessFeatures
    s(1000336000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceWorkgroupMemoryExplicitLayoutFeaturesKHR
    s(1000337000, 32, 48, true, &[Same(8, 16, 20), Structures(28, 40, 609, At(24))]), // VkCopyBufferInfo2
    s(1000337001, 48, 56, true, &[Same(8, 16, 32), Structures(40, 48, 610, At(36))]), // VkCopyImageInfo2
    s(1000337002, 40, 48, true, &[Same(8, 16, 24), Structures(32, 40, 612, At(28))]), // VkCopyBufferToImageInfo2
    s(1000337003, 40, 56, true, &[Same(8, 16, 28), Structures(36, 48, 612, At(32))]), // VkCopyImageToBufferInfo2
    s(1000337004, 48, 64, true, &[Same(8, 16, 32), Structures(40, 48, 611, At(36)), Same(44, 56, 4)]), // VkBlitImageInfo2
    s(1000337005, 48, 56, true, &[Same(8, 16, 32), Structures(40, 48, 613, At(36))]), // VkResolveImageInfo2
    s(1000337006, 32, 40, true, &[Same(8, 16, 24)]), // VkBufferCopy2
    s(1000337007, 76, 88, true, &[Same(8, 16, 68)]), // VkImageCopy2
    s(1000337008, 88, 96, true, &[Same(8, 16, 80)]), // VkImageBlit2
    s(1000337009, 64, 72, true, &[Same(8, 16, 56)]), // VkBufferImageCopy2
    s(1000337010, 76, 88, true, &[Same(8, 16, 68)]), // VkImageResolve2
    s(1000338000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImageCompressionControlFeaturesEXT
    s(1000338001, 20, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkImageCompressionControlEXT
    s(1000338002, 48, 56, true, &[Same(8, 16, 40)]), // VkSubresourceLayout2
    s(1000338003, 20, 32, true, &[Same(8, 16, 12)]), // VkImageSubresource2
    s(1000338004, 16, 24, true, &[Same(8, 16, 8)]), // VkImageCompressionPropertiesEXT
    s(1000339000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceAttachmentFeedbackLoopLayoutFeaturesEXT
    s(1000340000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDevice4444FormatsFeaturesEXT
    s(1000341000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceFaultFeaturesEXT
    s(1000341001, 24, 32, true, &[Same(8, 16, 16)]), // VkDeviceFaultCountsEXT
    s(1000341002, 276, 296, true, &[Same(8, 16, 256), Address(264, 272), Address(268, 280), Address(272, 288)]), // VkDeviceFaultInfoEXT
    s(1000342000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceRasterizationOrderAttachmentAccessFeaturesEXT
    s(1000344000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRGBA10X6FormatsFeaturesEXT
    s(1000347000, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDeviceRayTracingPipelineFeaturesKHR
    s(1000347001, 40, 48, true, &[Same(8, 16, 32)]), // VkPhysicalDeviceRayTracingPipelinePropertiesKHR
    s(1000348013, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRayQueryFeaturesKHR
    s(1000351000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMutableDescriptorTypeFeaturesEXT
    s(1000351002, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 1061, At(8))]), // VkMutableDescriptorTypeCreateInfoEXT
    s(1000352000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceVertexInputDynamicStateFeaturesEXT
    s(1000352001, 24, 32, true, &[Same(8, 16, 16)]), // VkVertexInputBindingDescription2EXT
    s(1000352002, 24, 32, true, &[Same(8, 16, 16)]), // VkVertexInputAttributeDescription2EXT
    s(1000353000, 48, 56, true, &[Same(8, 16, 40)]), // VkPhysicalDeviceDrmPropertiesEXT
    s(1000354000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceAddressBindingReportFeaturesEXT
    s(1000354001, 40, 48, true, &[Same(8, 16, 28)]), // VkDeviceAddressBindingCallbackDataEXT
    s(1000355000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDepthClipControlFeaturesEXT
    s(1000355001, 12, 24, true, &[Same(8, 16, 4)]), // VkPipelineViewportDepthClipControlCreateInfoEXT
    s(1000356000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDevicePrimitiveTopologyListRestartFeaturesEXT
    s(1000360000, 32, 40, true, &[Same(8, 16, 24)]), // VkFormatProperties3
    s(1000361000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePresentModeFifoLatestReadyFeaturesKHR
    s(1000369000, 24, 32, true, &[Same(8, 16, 12)]), // VkSubpassShadingPipelineCreateInfoHUAWEI
    s(1000369001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceSubpassShadingFeaturesHUAWEI
    s(1000369002, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceSubpassShadingPropertiesHUAWEI
    s(1000370000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceInvocationMaskFeaturesHUAWEI
    s(1000371000, 24, 32, true, &[Same(8, 16, 12)]), // VkMemoryGetRemoteAddressInfoNV
    s(1000371001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceExternalMemoryRDMAFeaturesNV
    s(1000372001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePipelinePropertiesFeaturesEXT
    s(1000375000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceFrameBoundaryFeaturesEXT
    s(1000375001, 56, 88, true, &[Same(8, 16, 20), Address(28, 40), Same(32, 48, 4), Address(36, 56), Same(40, 64, 8), Size(48, 72), Address(52, 80)]), // VkFrameBoundaryEXT
    s(1000376000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMultisampledRenderToSingleSampledFeaturesEXT
    s(1000376001, 12, 24, true, &[Same(8, 16, 4)]), // VkSubpassResolvePerformanceQueryEXT
    s(1000376002, 16, 24, true, &[Same(8, 16, 8)]), // VkMultisampledRenderToSingleSampledInfoEXT
    s(1000377000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceExtendedDynamicState2FeaturesEXT
    s(1000381000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceColorWriteEnableFeaturesEXT
    s(1000381001, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPipelineColorWriteCreateInfoEXT
    s(1000382000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDevicePrimitivesGeneratedQueryFeaturesEXT
    s(1000386000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceRayTracingMaintenance1FeaturesKHR
    s(1000387000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderUntypedPointersFeaturesKHR
    s(1000388000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceGlobalPriorityQueryFeatures
    s(1000388001, 76, 88, true, &[Same(8, 16, 68)]), // VkQueueFamilyGlobalPriorityProperties
    s(1000391000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImageViewMinLodFeaturesEXT
    s(1000391001, 12, 24, true, &[Same(8, 16, 4)]), // VkImageViewMinLodCreateInfoEXT
    s(1000392000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMultiDrawFeaturesEXT
    s(1000392001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMultiDrawPropertiesEXT
    s(1000393000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceImage2DViewOf3DFeaturesEXT
    s(1000395000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceShaderTileImageFeaturesEXT
    s(1000395001, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceShaderTileImagePropertiesEXT
    s(1000396000, 80, 96, true, &[Same(8, 16, 28), Address(36, 48), Addresses(40, 56, None, At(32)), Same(48, 64, 32)]), // VkMicromapBuildInfoEXT
    s(1000396001, 12, 24, true, &[Address(8, 16)]), // VkMicromapVersionInfoEXT
    s(1000396002, 32, 40, true, &[Same(8, 16, 20)]), // VkCopyMicromapInfoEXT
    s(1000396003, 32, 40, true, &[Same(8, 16, 20)]), // VkCopyMicromapToMemoryInfoEXT
    s(1000396004, 32, 40, true, &[Same(8, 16, 20)]), // VkCopyMemoryToMicromapInfoEXT
    s(1000396005, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceOpacityMicromapFeaturesEXT
    s(1000396006, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceOpacityMicromapPropertiesEXT
    s(1000396007, 56, 64, true, &[Same(8, 16, 48)]), // VkMicromapCreateInfoEXT
    s(1000396008, 32, 40, true, &[Same(8, 16, 20)]), // VkMicromapBuildSizesInfoEXT
    s(1000396009, 56, 72, true, &[Same(8, 16, 32), Address(40, 48), Addresses(44, 56, None, At(36)), Same(48, 64, 8)]), // VkAccelerationStructureTrianglesOpacityMicromapEXT
    s(1000404000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceClusterCullingShaderFeaturesHUAWEI
    s(1000404001, 48, 56, true, &[Same(8, 16, 40)]), // VkPhysicalDeviceClusterCullingShaderPropertiesHUAWEI
    s(1000404002, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceClusterCullingShaderVrsFeaturesHUAWEI
    s(1000411000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceBorderColorSwizzleFeaturesEXT
    s(1000411001, 28, 40, true, &[Same(8, 16, 20)]), // VkSamplerBorderColorComponentMappingCreateInfoEXT
    s(1000412000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePageableDeviceLocalMemoryFeaturesEXT
    s(1000413000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMaintenance4Features
    s(1000413001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceMaintenance4Properties
    s(1000413002, 12, 24, true, &[Structures(8, 16, 11, One)]), // VkDeviceBufferMemoryRequirements
    s(1000413003, 16, 32, true, &[Structures(8, 16, 13, One), Same(12, 24, 4)]), // VkDeviceImageMemoryRequirements
    s(1000415000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceShaderCorePropertiesARM
    s(1000416000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShaderSubgroupRotateFeatures
    s(1000417000, 12, 24, true, &[Same(8, 16, 4)]), // VkDeviceQueueShaderCoreControlCreateInfoARM
    s(1000417001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceSchedulingControlsFeaturesARM
    s(1000417002, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceSchedulingControlsPropertiesARM
    s(1000417003, 20, 32, true, &[Same(8, 16, 12)]), // VkDispatchParametersARM
    s(1000417004, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceSchedulingControlsDispatchParametersPropertiesARM
    s(1000418000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImageSlicedViewOf3DFeaturesEXT
    s(1000418001, 16, 24, true, &[Same(8, 16, 8)]), // VkImageViewSlicedCreateInfoEXT
    s(1000420000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDescriptorSetHostMappingFeaturesVALVE
    s(1000420001, 24, 32, true, &[Same(8, 16, 12)]), // VkDescriptorSetBindingReferenceVALVE
    s(1000420002, 16, 32, true, &[Size(8, 16), Same(12, 24, 4)]), // VkDescriptorSetLayoutHostMappingInfoVALVE
    s(1000421000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDepthClampZeroOneFeaturesKHR
    s(1000422000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceNonSeamlessCubeMapFeaturesEXT
    s(1000424000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRenderPassStripedFeaturesARM
    s(1000424001, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceRenderPassStripedPropertiesARM
    s(1000424002, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 706, At(8))]), // VkRenderPassStripeBeginInfoARM
    s(1000424003, 24, 32, true, &[Same(8, 16, 16)]), // VkRenderPassStripeInfoARM
    s(1000424004, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 548, At(8))]), // VkRenderPassStripeSubmitInfoARM
    s(1000425000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceFragmentDensityMapOffsetFeaturesEXT
    s(1000425001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceFragmentDensityMapOffsetPropertiesEXT
    s(1000425002, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkRenderPassFragmentDensityMapOffsetEndInfoEXT
    s(1000426000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCopyMemoryIndirectFeaturesNV
    s(1000426001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCopyMemoryIndirectPropertiesKHR
    s(1000427000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMemoryDecompressionFeaturesEXT
    s(1000427001, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceMemoryDecompressionPropertiesEXT
    s(1000428000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceDeviceGeneratedCommandsComputeFeaturesNV
    s(1000428001, 32, 40, true, &[Same(8, 16, 24)]), // VkComputePipelineIndirectBufferInfoNV
    s(1000428002, 24, 32, true, &[Same(8, 16, 16)]), // VkPipelineIndirectDeviceAddressInfoNV
    s(1000429008, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceRayTracingLinearSweptSpheresFeaturesNV
    s(1000429009, 88, 96, true, &[Same(8, 16, 80)]), // VkAccelerationStructureGeometryLinearSweptSpheresDataNV
    s(1000429010, 80, 88, true, &[Same(8, 16, 72)]), // VkAccelerationStructureGeometrySpheresDataNV
    s(1000430000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceLinearColorAttachmentFeaturesNV
    s(1000434000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderMaximalReconvergenceFeaturesKHR
    s(1000437000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImageCompressionControlSwapchainFeaturesEXT
    s(1000440000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceImageProcessingFeaturesQCOM
    s(1000440001, 36, 48, true, &[Same(8, 16, 28)]), // VkPhysicalDeviceImageProcessingPropertiesQCOM
    s(1000440002, 28, 40, true, &[Same(8, 16, 20)]), // VkImageViewSampleWeightCreateInfoQCOM
    s(1000451000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceNestedCommandBufferFeaturesEXT
    s(1000451001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceNestedCommandBufferPropertiesEXT
    s(1000453000, 12, 24, true, &[Same(8, 16, 4)]), // VkExternalMemoryAcquireUnmodifiedEXT
    s(1000455000, 132, 144, true, &[Same(8, 16, 124)]), // VkPhysicalDeviceExtendedDynamicState3FeaturesEXT
    s(1000455001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceExtendedDynamicState3PropertiesEXT
    s(1000458000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceSubpassMergeFeedbackFeaturesEXT
    s(1000458001, 12, 24, true, &[Same(8, 16, 4)]), // VkRenderPassCreationControlEXT
    s(1000458002, 12, 24, true, &[Address(8, 16)]), // VkRenderPassCreationFeedbackCreateInfoEXT
    s(1000458003, 12, 24, true, &[Address(8, 16)]), // VkRenderPassSubpassFeedbackCreateInfoEXT
    s(1000460000, 32, 48, true, &[Same(8, 16, 8), Structures(16, 24, 742, One), Same(20, 32, 8), Address(28, 40)]), // VkTensorCreateInfoARM
    s(1000460001, 32, 40, true, &[Same(8, 16, 20)]), // VkTensorViewCreateInfoARM
    s(1000460002, 32, 40, true, &[Same(8, 16, 24)]), // VkBindTensorMemoryInfoARM
    s(1000460003, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkWriteDescriptorSetTensorARM
    s(1000460004, 80, 88, true, &[Same(8, 16, 72)]), // VkPhysicalDeviceTensorPropertiesARM
    s(1000460005, 24, 32, true, &[Same(8, 16, 16)]), // VkTensorFormatPropertiesARM
    s(1000460006, 40, 56, true, &[Same(8, 16, 12), Address(20, 32), Address(24, 40), Same(32, 48, 8)]), // VkTensorDescriptionARM
    s(1000460007, 16, 24, true, &[Same(8, 16, 8)]), // VkTensorMemoryRequirementsInfoARM
    s(1000460008, 56, 64, true, &[Same(8, 16, 48)]), // VkTensorMemoryBarrierARM
    s(1000460009, 32, 40, true, &[Same(8, 16, 24)]), // VkPhysicalDeviceTensorFeaturesARM
    s(1000460010, 12, 24, true, &[Structures(8, 16, 736, One)]), // VkDeviceTensorMemoryRequirementsARM
    s(1000460011, 32, 48, true, &[Same(8, 16, 20), Structures(28, 40, 748, At(24))]), // VkCopyTensorInfoARM
    s(1000460012, 24, 48, true, &[Same(8, 16, 4), Address(12, 24), Address(16, 32), Address(20, 40)]), // VkTensorCopyARM
    s(1000460013, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 744, At(8))]), // VkTensorDependencyInfoARM
    s(1000460014, 16, 24, true, &[Same(8, 16, 8)]), // VkMemoryDedicatedAllocateInfoTensorARM
    s(1000460015, 24, 40, true, &[Same(8, 16, 8), Structures(16, 24, 742, One), Same(20, 32, 4)]), // VkPhysicalDeviceExternalTensorInfoARM
    s(1000460016, 20, 32, true, &[Same(8, 16, 12)]), // VkExternalTensorPropertiesARM
    s(1000460017, 12, 24, true, &[Same(8, 16, 4)]), // VkExternalMemoryTensorCreateInfoARM
    s(1000460018, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDescriptorBufferTensorFeaturesARM
    s(1000460019, 20, 40, true, &[Size(8, 16), Size(12, 24), Size(16, 32)]), // VkPhysicalDeviceDescriptorBufferTensorPropertiesARM
    s(1000460020, 16, 24, true, &[Same(8, 16, 8)]), // VkDescriptorGetTensorInfoARM
    s(1000460021, 16, 24, true, &[Same(8, 16, 8)]), // VkTensorCaptureDescriptorDataInfoARM
    s(1000460022, 16, 24, true, &[Same(8, 16, 8)]), // VkTensorViewCaptureDescriptorDataInfoARM
    s(1000460023, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkFrameBoundaryTensorsARM
    s(1000462000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderModuleIdentifierFeaturesEXT
    s(1000462001, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceShaderModuleIdentifierPropertiesEXT
    s(1000462002, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPipelineShaderStageModuleIdentifierCreateInfoEXT
    s(1000462003, 44, 56, true, &[Same(8, 16, 36)]), // VkShaderModuleIdentifierEXT
    s(1000464000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceOpticalFlowFeaturesNV
    s(1000464001, 52, 64, true, &[Same(8, 16, 44)]), // VkPhysicalDeviceOpticalFlowPropertiesNV
    s(1000464002, 12, 24, true, &[Same(8, 16, 4)]), // VkOpticalFlowImageFormatInfoNV
    s(1000464003, 12, 24, true, &[Same(8, 16, 4)]), // VkOpticalFlowImageFormatPropertiesNV
    s(1000464004, 44, 56, true, &[Same(8, 16, 36)]), // VkOpticalFlowSessionCreateInfoNV
    s(1000464005, 20, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkOpticalFlowExecuteInfoNV
    s(1000464010, 20, 32, true, &[Same(8, 16, 8), Address(16, 24)]), // VkOpticalFlowSessionCreatePrivateDataInfoNV
    s(1000465000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceLegacyDitheringFeaturesEXT
    s(1000466000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePipelineProtectedAccessFeatures
    s(1000470000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMaintenance5Features
    s(1000470001, 32, 40, true, &[Same(8, 16, 24)]), // VkPhysicalDeviceMaintenance5Properties
    s(1000470003, 28, 40, true, &[Same(8, 16, 8), Address(16, 24), Same(20, 32, 8)]), // VkRenderingAreaInfo
    s(1000470004, 16, 32, true, &[Structures(8, 16, 13, One), Structures(12, 24, 617, One)]), // VkDeviceImageSubresourceInfo
    s(1000470005, 16, 24, true, &[Same(8, 16, 8)]), // VkPipelineCreateFlags2CreateInfo
    s(1000470006, 16, 24, true, &[Same(8, 16, 8)]), // VkBufferUsageFlags2CreateInfo
    s(1000476000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceAntiLagFeaturesAMD
    s(1000476001, 20, 32, true, &[Same(8, 16, 8), Structures(16, 24, 781, One)]), // VkAntiLagDataAMD
    s(1000476002, 24, 32, true, &[Same(8, 16, 16)]), // VkAntiLagPresentationInfoAMD
    s(1000479000, 12, 24, true, &[Same(8, 16, 4)]), // VkSurfaceCapabilitiesPresentId2KHR
    s(1000479001, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPresentId2KHR
    s(1000479002, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePresentId2FeaturesKHR
    s(1000480000, 12, 24, true, &[Same(8, 16, 4)]), // VkSurfaceCapabilitiesPresentWait2KHR
    s(1000480001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePresentWait2FeaturesKHR
    s(1000480002, 24, 32, true, &[Same(8, 16, 16)]), // VkPresentWait2InfoKHR
    s(1000481000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRayTracingPositionFetchFeaturesKHR
    s(1000482000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderObjectFeaturesEXT
    s(1000482001, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDeviceShaderObjectPropertiesEXT
    s(1000482002, 56, 96, true, &[Same(8, 16, 16), Size(24, 32), Address(28, 40), Address(32, 48), Same(36, 56, 4), Address(40, 64), Same(44, 72, 4), Address(48, 80), Structures(52, 88, 1072, One)]), // VkShaderCreateInfoEXT
    s(1000483000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePipelineBinaryFeaturesKHR
    s(1000483001, 32, 40, true, &[Structures(8, 16, 1066, One), Same(16, 24, 8), Structures(24, 32, 799, One)]), // VkPipelineBinaryCreateInfoKHR
    s(1000483002, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPipelineBinaryInfoKHR
    s(1000483003, 44, 56, true, &[Same(8, 16, 36)]), // VkPipelineBinaryKeyKHR
    s(1000483004, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDevicePipelineBinaryPropertiesKHR
    s(1000483005, 16, 24, true, &[Same(8, 16, 8)]), // VkReleaseCapturedPipelineDataInfoKHR
    s(1000483006, 16, 24, true, &[Same(8, 16, 8)]), // VkPipelineBinaryDataInfoKHR
    s(1000483007, 8, 16, true, &[]), // VkPipelineCreateInfoKHR
    s(1000483008, 12, 24, true, &[Same(8, 16, 4)]), // VkDevicePipelineBinaryInternalCacheControlKHR
    s(1000483009, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPipelineBinaryHandlesInfoKHR
    s(1000484000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceTilePropertiesFeaturesQCOM
    s(1000484001, 36, 48, true, &[Same(8, 16, 28)]), // VkTilePropertiesQCOM
    s(1000485000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceAmigoProfilingFeaturesSEC
    s(1000485001, 24, 32, true, &[Same(8, 16, 16)]), // VkAmigoProfilingSubmitInfoSEC
    s(1000488000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMultiviewPerViewViewportsFeaturesQCOM
    s(1000490000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRayTracingInvocationReorderFeaturesNV
    s(1000490001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRayTracingInvocationReorderPropertiesNV
    s(1000491000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceCooperativeVectorFeaturesNV
    s(1000491001, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceCooperativeVectorPropertiesNV
    s(1000491002, 32, 40, true, &[Same(8, 16, 24)]), // VkCooperativeVectorPropertiesNV
    s(1000491004, 72, 96, true, &[Size(8, 16), Same(16, 24, 8), SizeOut(24, 32), Same(32, 40, 28), Size(60, 72), Same(64, 80, 4), Size(68, 88)]), // VkConvertCooperativeVectorMatrixInfoNV
    s(1000492000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceExtendedSparseAddressSpaceFeaturesNV
    s(1000492001, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceExtendedSparseAddressSpacePropertiesNV
    s(1000495000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceLegacyVertexAttributesFeaturesEXT
    s(1000495001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceLegacyVertexAttributesPropertiesEXT
    s(1000496000, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 1060, At(8))]), // VkLayerSettingsCreateInfoEXT
    s(1000497000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderCoreBuiltinsFeaturesARM
    s(1000497001, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceShaderCoreBuiltinsPropertiesARM
    s(1000498000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePipelineLibraryGroupHandlesFeaturesKHR
    s(1000499000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDynamicRenderingUnusedAttachmentsFeaturesEXT
    s(1000504000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceInternallySynchronizedQueuesFeaturesKHR
    s(1000505000, 20, 32, true, &[Same(8, 16, 12)]), // VkLatencySleepModeInfoNV
    s(1000505001, 24, 32, true, &[Same(8, 16, 16)]), // VkLatencySleepInfoNV
    s(1000505002, 24, 32, true, &[Same(8, 16, 12)]), // VkSetLatencyMarkerInfoNV
    s(1000505003, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 827, At(8))]), // VkGetLatencyMarkerInfoNV
    s(1000505004, 120, 128, true, &[Same(8, 16, 112)]), // VkLatencyTimingsFrameReportNV
    s(1000505005, 16, 24, true, &[Same(8, 16, 8)]), // VkLatencySubmissionPresentIdNV
    s(1000505006, 12, 24, true, &[Same(8, 16, 4)]), // VkOutOfBandQueueTypeInfoNV
    s(1000505007, 12, 24, true, &[Same(8, 16, 4)]), // VkSwapchainLatencyCreateInfoNV
    s(1000505008, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkLatencySurfaceCapabilitiesNV
    s(1000506000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceCooperativeMatrixFeaturesKHR
    s(1000506001, 44, 56, true, &[Same(8, 16, 36)]), // VkCooperativeMatrixPropertiesKHR
    s(1000506002, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCooperativeMatrixPropertiesKHR
    s(1000507000, 32, 48, true, &[Same(8, 16, 20), Structures(28, 40, 837, At(24))]), // VkDataGraphPipelineCreateInfoARM
    s(1000507001, 24, 32, true, &[Same(8, 16, 16)]), // VkDataGraphPipelineSessionCreateInfoARM
    s(1000507002, 20, 32, true, &[Same(8, 16, 12)]), // VkDataGraphPipelineResourceInfoARM
    s(1000507003, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkDataGraphPipelineConstantARM
    s(1000507004, 24, 32, true, &[Same(8, 16, 16)]), // VkDataGraphPipelineSessionMemoryRequirementsInfoARM
    s(1000507005, 40, 48, true, &[Same(8, 16, 32)]), // VkBindDataGraphPipelineSessionMemoryInfoARM
    s(1000507006, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDeviceDataGraphFeaturesARM
    s(1000507007, 32, 56, true, &[Same(8, 16, 8), Address(16, 24), Structures(20, 32, 1072, One), Same(24, 40, 4), Structures(28, 48, 838, At(24))]), // VkDataGraphPipelineShaderModuleCreateInfoARM
    s(1000507008, 24, 40, true, &[Same(8, 16, 8), Size(16, 24), Address(20, 32)]), // VkDataGraphPipelinePropertyQueryResultARM
    s(1000507009, 16, 24, true, &[Same(8, 16, 8)]), // VkDataGraphPipelineInfoARM
    s(1000507010, 12, 24, true, &[Address(8, 16)]), // VkDataGraphPipelineCompilerControlCreateInfoARM
    s(1000507011, 16, 24, true, &[Same(8, 16, 8)]), // VkDataGraphPipelineSessionBindPointRequirementsInfoARM
    s(1000507012, 20, 32, true, &[Same(8, 16, 12)]), // VkDataGraphPipelineSessionBindPointRequirementARM
    s(1000507013, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkDataGraphPipelineIdentifierCreateInfoARM
    s(1000507014, 16, 24, true, &[Same(8, 16, 8)]), // VkDataGraphPipelineDispatchInfoARM
    s(1000507015, 20, 32, true, &[Same(8, 16, 12)]), // VkDataGraphPipelineConstantTensorSemiStructuredSparsityInfoARM
    s(1000507016, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkDataGraphProcessingEngineCreateInfoARM
    s(1000507017, 16, 24, true, &[Same(8, 16, 8)]), // VkQueueFamilyDataGraphProcessingEnginePropertiesARM
    s(1000507018, 152, 160, true, &[Same(8, 16, 144)]), // VkQueueFamilyDataGraphPropertiesARM
    s(1000507019, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceQueueFamilyDataGraphProcessingEngineInfoARM
    s(1000510000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMultiviewPerViewRenderAreasFeaturesQCOM
    s(1000510001, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkMultiviewPerViewRenderAreasRenderPassBeginInfoQCOM
    s(1000511000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceComputeShaderDerivativesPropertiesKHR
    s(1000516000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDevicePerStageDescriptorSetFeaturesNV
    s(1000518000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImageProcessing2FeaturesQCOM
    s(1000518001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceImageProcessing2PropertiesQCOM
    s(1000518002, 20, 32, true, &[Same(8, 16, 12)]), // VkSamplerBlockMatchWindowCreateInfoQCOM
    s(1000519000, 12, 24, true, &[Same(8, 16, 4)]), // VkSamplerCubicWeightsCreateInfoQCOM
    s(1000519001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCubicWeightsFeaturesQCOM
    s(1000519002, 12, 24, true, &[Same(8, 16, 4)]), // VkBlitImageCubicWeightsInfoQCOM
    s(1000520000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceYcbcrDegammaFeaturesQCOM
    s(1000520001, 16, 24, true, &[Same(8, 16, 8)]), // VkSamplerYcbcrConversionYcbcrDegammaCreateInfoQCOM
    s(1000521000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCubicClampFeaturesQCOM
    s(1000524000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceAttachmentFeedbackLoopDynamicStateFeaturesEXT
    s(1000525000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceVertexAttributeDivisorProperties
    s(1000527000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceUnifiedImageLayoutsFeaturesKHR
    s(1000527001, 12, 24, true, &[Same(8, 16, 4)]), // VkAttachmentFeedbackLoopInfoEXT
    s(1000528000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderFloatControls2Features
    s(1000530000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceLayeredDriverPropertiesMSFT
    s(1000544000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderExpectAssumeFeatures
    s(1000545000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMaintenance6Features
    s(1000545001, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceMaintenance6Properties
    s(1000545002, 12, 24, true, &[Address(8, 16)]), // VkBindMemoryStatus
    s(1000545003, 48, 64, true, &[Same(8, 16, 24), Address(32, 40), Same(36, 48, 4), Address(40, 56)]), // VkBindDescriptorSetsInfo
    s(1000545004, 32, 48, true, &[Same(8, 16, 20), Address(28, 40)]), // VkPushConstantsInfo
    s(1000545005, 40, 48, true, &[Same(8, 16, 24), Structures(32, 40, 34, At(28))]), // VkPushDescriptorSetInfo
    s(1000545006, 32, 48, true, &[Same(8, 16, 20), Address(28, 40)]), // VkPushDescriptorSetWithTemplateInfo
    s(1000545007, 40, 56, true, &[Same(8, 16, 24), Address(32, 40), Address(36, 48)]), // VkSetDescriptorBufferOffsetsInfoEXT
    s(1000545008, 32, 40, true, &[Same(8, 16, 20)]), // VkBindDescriptorBufferEmbeddedSamplersInfoEXT
    s(1000546000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDescriptorPoolOverallocationFeaturesNV
    s(1000547000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceTileMemoryHeapFeaturesQCOM
    s(1000547001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceTileMemoryHeapPropertiesQCOM
    s(1000547002, 24, 32, true, &[Same(8, 16, 16)]), // VkTileMemoryRequirementsQCOM
    s(1000547003, 16, 24, true, &[Same(8, 16, 8)]), // VkTileMemoryBindInfoQCOM
    s(1000547004, 16, 24, true, &[Same(8, 16, 8)]), // VkTileMemorySizeInfoQCOM
    s(1000549000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceCopyMemoryIndirectFeaturesKHR
    s(1000549002, 48, 56, true, &[Same(8, 16, 40)]), // VkCopyMemoryIndirectInfoKHR
    s(1000549003, 56, 72, true, &[Same(8, 16, 44), Address(52, 64)]), // VkCopyMemoryToImageIndirectInfoKHR
    s(1000550002, 24, 40, true, &[Same(8, 16, 12), Address(20, 32)]), // VkDecompressMemoryInfoEXT
    s(1000551000, 12, 24, true, &[Same(8, 16, 4)]), // VkDisplaySurfaceStereoCreateInfoNV
    s(1000551001, 12, 24, true, &[Same(8, 16, 4)]), // VkDisplayModeStereoPropertiesNV
    s(1000555000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRawAccessChainsFeaturesNV
    s(1000556000, 12, 24, true, &[Same(8, 16, 4)]), // VkExternalComputeQueueDeviceCreateInfoNV
    s(1000556001, 12, 24, true, &[Object(8, 16, 1)]), // VkExternalComputeQueueCreateInfoNV
    s(1000556002, 12, 24, true, &[Same(8, 16, 4)]), // VkExternalComputeQueueDataParamsNV
    s(1000556003, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceExternalComputeQueuePropertiesNV
    s(1000558000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderRelaxedExtendedInstructionFeaturesKHR
    s(1000559000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCommandBufferInheritanceFeaturesNV
    s(1000562000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMaintenance7FeaturesKHR
    s(1000562001, 40, 48, true, &[Same(8, 16, 32)]), // VkPhysicalDeviceMaintenance7PropertiesKHR
    s(1000562002, 16, 32, true, &[Same(8, 16, 4), Structures(12, 24, 906, At(8))]), // VkPhysicalDeviceLayeredApiPropertiesListKHR
    s(1000562003, 276, 288, true, &[Same(8, 16, 268)]), // VkPhysicalDeviceLayeredApiPropertiesKHR
    s(1000562004, 832, 856, true, &[Inner(8, 16, 93, 1)]), // VkPhysicalDeviceLayeredApiVulkanPropertiesKHR
    s(1000563000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderAtomicFloat16VectorFeaturesNV
    s(1000564000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderReplicatedCompositesFeaturesEXT
    s(1000565000, 48, 56, true, &[Same(8, 16, 40)]), // VkTensorExplicitTilingFormatPropertiesARM
    s(1000565001, 24, 32, true, &[Same(8, 16, 16)]), // VkTensorRollingBackingCreateInfoARM
    s(1000567000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShaderFloat8FeaturesEXT
    s(1000568000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRayTracingValidationFeaturesNV
    s(1000569000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceClusterAccelerationStructureFeaturesNV
    s(1000569001, 40, 48, true, &[Same(8, 16, 32)]), // VkPhysicalDeviceClusterAccelerationStructurePropertiesNV
    s(1000569002, 16, 24, true, &[Same(8, 16, 8)]), // VkClusterAccelerationStructureClustersBottomLevelInputNV
    s(1000569003, 40, 48, true, &[Same(8, 16, 32)]), // VkClusterAccelerationStructureTriangleClusterInputNV
    s(1000569004, 24, 32, true, &[Same(8, 16, 16)]), // VkClusterAccelerationStructureMoveObjectsInputNV
    s(1000569005, 28, 40, true, &[Same(8, 16, 16), Choice(16, &[(1, Structures(24, 32, 916, One)), (2, Structures(24, 32, 917, One)), (3, Structures(24, 32, 917, One)), (4, Structures(24, 32, 917, One)), (5, Structures(24, 32, 917, One)), (0, Structures(24, 32, 918, One))])]), // VkClusterAccelerationStructureInputInfoNV
    s(1000569006, 144, 160, true, &[Inner(8, 16, 919, 1), Same(40, 56, 100)]), // VkClusterAccelerationStructureCommandsInfoNV
    s(1000569007, 12, 24, true, &[Same(8, 16, 4)]), // VkRayTracingPipelineClusterAccelerationStructureCreateInfoNV
    s(1000570000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePartitionedAccelerationStructureFeaturesNV
    s(1000570001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePartitionedAccelerationStructurePropertiesNV
    s(1000570002, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkWriteDescriptorSetPartitionedAccelerationStructureNV
    s(1000570003, 28, 40, true, &[Same(8, 16, 20)]), // VkPartitionedAccelerationStructureInstancesInputNV
    s(1000570004, 80, 96, true, &[Inner(8, 16, 925, 1), Same(40, 56, 40)]), // VkBuildPartitionedAccelerationStructureInfoNV
    s(1000570005, 12, 24, true, &[Same(8, 16, 4)]), // VkPartitionedAccelerationStructureFlagsNV
    s(1000572000, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceDeviceGeneratedCommandsFeaturesEXT
    s(1000572001, 56, 64, true, &[Same(8, 16, 48)]), // VkPhysicalDeviceDeviceGeneratedCommandsPropertiesEXT
    s(1000572002, 32, 40, true, &[Same(8, 16, 24)]), // VkGeneratedCommandsMemoryRequirementsInfoEXT
    s(1000572003, 16, 32, true, &[Same(8, 16, 4), Choice(8, &[(0, Structures(12, 24, 937, One)), (1, Structures(12, 24, 938, One))])]), // VkIndirectExecutionSetCreateInfoEXT
    s(1000572004, 88, 96, true, &[Same(8, 16, 76)]), // VkGeneratedCommandsInfoEXT
    s(1000572006, 40, 56, true, &[Same(8, 16, 28), Structures(36, 48, 934, At(32))]), // VkIndirectCommandsLayoutCreateInfoEXT
    s(1000572007, 20, 40, true, &[Same(8, 16, 4), Choice(8, &[(1, Address(12, 24)), (2, Address(12, 24)), (1000135000, Address(12, 24)), (1000135001, Address(12, 24)), (4, Address(12, 24)), (3, Address(12, 24)), (0, Address(12, 24))]), Same(16, 32, 4)]), // VkIndirectCommandsLayoutTokenEXT
    s(1000572008, 24, 32, true, &[Same(8, 16, 16)]), // VkWriteIndirectExecutionSetPipelineEXT
    s(1000572009, 24, 32, true, &[Same(8, 16, 16)]), // VkWriteIndirectExecutionSetShaderEXT
    s(1000572010, 24, 32, true, &[Same(8, 16, 12)]), // VkIndirectExecutionSetPipelineInfoEXT
    s(1000572011, 32, 56, true, &[Same(8, 16, 4), Address(12, 24), Structures(16, 32, 939, At(8)), Same(20, 40, 8), Address(28, 48)]), // VkIndirectExecutionSetShaderInfoEXT
    s(1000572012, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkIndirectExecutionSetShaderLayoutInfoEXT
    s(1000572013, 16, 24, true, &[Same(8, 16, 8)]), // VkGeneratedCommandsPipelineInfoEXT
    s(1000572014, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkGeneratedCommandsShaderInfoEXT
    s(1000573000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceFaultFeaturesKHR
    s(1000573001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceFaultPropertiesKHR
    s(1000573002, 600, 608, true, &[Same(8, 16, 592)]), // VkDeviceFaultInfoKHR
    s(1000573003, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkDeviceFaultDebugInfoKHR
    s(1000574000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMaintenance8FeaturesKHR
    s(1000574002, 24, 32, true, &[Same(8, 16, 16)]), // VkMemoryBarrierAccessFlags3KHR
    s(1000575000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImageAlignmentControlFeaturesMESA
    s(1000575001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImageAlignmentControlPropertiesMESA
    s(1000575002, 12, 24, true, &[Same(8, 16, 4)]), // VkImageAlignmentControlCreateInfoMESA
    s(1000579000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceShaderFmaFeaturesKHR
    s(1000580000, 12, 24, true, &[Same(8, 16, 4)]), // VkPushConstantBankInfoNV
    s(1000580001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePushConstantBankFeaturesNV
    s(1000580002, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDevicePushConstantBankPropertiesNV
    s(1000581000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceRayTracingInvocationReorderFeaturesEXT
    s(1000581001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceRayTracingInvocationReorderPropertiesEXT
    s(1000582000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDepthClampControlFeaturesEXT
    s(1000582001, 16, 32, true, &[Same(8, 16, 4), Address(12, 24)]), // VkPipelineViewportDepthClampControlCreateInfoEXT
    s(1000584000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMaintenance9FeaturesKHR
    s(1000584001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceMaintenance9PropertiesKHR
    s(1000584002, 12, 24, true, &[Same(8, 16, 4)]), // VkQueueFamilyOwnershipTransferPropertiesKHR
    s(1000590000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceHdrVividFeaturesHUAWEI
    s(1000590001, 16, 32, true, &[Size(8, 16), Address(12, 24)]), // VkHdrVividDynamicMetadataHUAWEI
    s(1000593000, 36, 48, true, &[Same(8, 16, 28)]), // VkPhysicalDeviceCooperativeMatrix2FeaturesNV
    s(1000593001, 48, 56, true, &[Same(8, 16, 40)]), // VkCooperativeMatrixFlexibleDimensionsPropertiesNV
    s(1000593002, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceCooperativeMatrix2PropertiesNV
    s(1000596000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePipelineOpacityMicromapFeaturesARM
    s(1000605000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePerformanceCountersByRegionFeaturesARM
    s(1000605001, 32, 40, true, &[Same(8, 16, 24)]), // VkPhysicalDevicePerformanceCountersByRegionPropertiesARM
    s(1000605002, 12, 24, true, &[Same(8, 16, 4)]), // VkPerformanceCounterARM
    s(1000605003, 268, 280, true, &[Same(8, 16, 260)]), // VkPerformanceCounterDescriptionARM
    s(1000605004, 28, 48, true, &[Same(8, 16, 4), Address(12, 24), Same(16, 32, 8), Address(24, 40)]), // VkRenderPassPerformanceCountersByRegionBeginInfoARM
    s(1000607000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderInstrumentationFeaturesARM
    s(1000607001, 16, 24, true, &[Same(8, 16, 8)]), // VkPhysicalDeviceShaderInstrumentationPropertiesARM
    s(1000607002, 8, 16, true, &[]), // VkShaderInstrumentationCreateInfoARM
    s(1000607003, 520, 528, true, &[Same(8, 16, 512)]), // VkShaderInstrumentationMetricDescriptionARM
    s(1000608000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceVertexAttributeRobustnessFeaturesEXT
    s(1000609000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceFormatPackFeaturesARM
    s(1000611000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceFragmentDensityMapLayeredFeaturesVALVE
    s(1000611001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceFragmentDensityMapLayeredPropertiesVALVE
    s(1000611002, 12, 24, true, &[Same(8, 16, 4)]), // VkPipelineFragmentDensityMapLayeredCreateInfoVALVE
    s(1000613000, 16, 24, true, &[Same(8, 16, 8)]), // VkSetPresentConfigNV
    s(1000613001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePresentMeteringFeaturesNV
    s(1000616000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMultisampledRenderToSwapchainFeaturesEXT
    s(1000616001, 12, 24, true, &[Same(8, 16, 4)]), // VkSwapchainFlagsSurfaceCapabilitiesEXT
    s(1000619003, 8, 16, true, &[]), // VkRenderingEndInfoKHR
    s(1000620000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceZeroInitializeDeviceMemoryFeaturesEXT
    s(1000623000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceOpacityMicromapFeaturesKHR
    s(1000623001, 32, 40, true, &[Same(8, 16, 24)]), // VkPhysicalDeviceOpacityMicromapPropertiesKHR
    s(1000623002, 48, 64, true, &[Same(8, 16, 4), Address(12, 24), Addresses(16, 32, None, At(8)), Same(24, 40, 24)]), // VkAccelerationStructureGeometryMicromapDataKHR
    s(1000623003, 48, 56, true, &[Same(8, 16, 40)]), // VkAccelerationStructureTrianglesOpacityMicromapKHR
    s(1000627000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShader64BitIndexingFeaturesEXT
    s(1000628000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCustomResolveFeaturesEXT
    s(1000628001, 8, 16, true, &[]), // VkBeginCustomResolveInfoEXT
    s(1000628002, 28, 40, true, &[Same(8, 16, 8), Address(16, 24), Same(20, 32, 8)]), // VkCustomResolveCreateInfoEXT
    s(1000629000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDataGraphModelFeaturesQCOM
    s(1000629001, 12, 24, true, &[Address(8, 16)]), // VkDataGraphPipelineBuiltinModelCreateInfoQCOM
    s(1000630000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMaintenance10FeaturesKHR
    s(1000630001, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceMaintenance10PropertiesKHR
    s(1000630002, 12, 24, true, &[Same(8, 16, 4)]), // VkRenderingAttachmentFlagsInfoKHR
    s(1000630004, 20, 32, true, &[Same(8, 16, 12)]), // VkResolveImageModeInfoKHR
    s(1000631000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDataGraphOpticalFlowFeaturesARM
    s(1000631002, 44, 56, true, &[Same(8, 16, 36)]), // VkDataGraphPipelineOpticalFlowCreateInfoARM
    s(1000631003, 12, 24, true, &[Same(8, 16, 4)]), // VkDataGraphOpticalFlowImageFormatInfoARM
    s(1000631004, 12, 24, true, &[Same(8, 16, 4)]), // VkDataGraphOpticalFlowImageFormatPropertiesARM
    s(1000631005, 16, 24, true, &[Same(8, 16, 8)]), // VkDataGraphPipelineOpticalFlowDispatchInfoARM
    s(1000631006, 12, 24, true, &[Same(8, 16, 4)]), // VkDataGraphPipelineResourceInfoImageLayoutARM
    s(1000631007, 20, 32, true, &[Same(8, 16, 8), Structures(16, 24, 1009, At(12))]), // VkDataGraphPipelineSingleNodeCreateInfoARM
    s(1000631008, 20, 32, true, &[Same(8, 16, 12)]), // VkDataGraphPipelineSingleNodeConnectionARM
    s(1000635000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderLongVectorFeaturesEXT
    s(1000635001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderLongVectorPropertiesEXT
    s(1000637000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePipelineCacheIncrementalModeFeaturesSEC
    s(1000642000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderUniformBufferUnsizedArrayFeaturesEXT
    s(1000645000, 16, 24, true, &[Same(8, 16, 8)]), // VkComputeOccupancyPriorityParametersNV
    s(1000645001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceComputeOccupancyPriorityFeaturesNV
    s(1000657000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceMaintenance11FeaturesKHR
    s(1000657001, 20, 32, true, &[Same(8, 16, 12)]), // VkQueueFamilyOptimalImageTransferGranularityPropertiesKHR
    s(1000659000, 28, 40, true, &[Same(8, 16, 20)]), // VkPhysicalDeviceCooperativeMatrixMaintenance1FeaturesEXT
    s(1000659001, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceCooperativeMatrixInfo2EXT
    s(1000659002, 36, 48, true, &[Same(8, 16, 28)]), // VkCooperativeMatrixProperties2EXT
    s(1000662000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceShaderSubgroupPartitionedFeaturesEXT
    s(1000668000, 32, 40, true, &[Same(8, 16, 24)]), // VkFormatProperties4KHR
    s(1000668001, 16, 24, true, &[Same(8, 16, 8)]), // VkImageCreateFlags2CreateInfoKHR
    s(1000668002, 16, 24, true, &[Same(8, 16, 8)]), // VkImageUsageFlags2CreateInfoKHR
    s(1000668003, 16, 24, true, &[Same(8, 16, 8)]), // VkImageViewUsage2CreateInfoKHR
    s(1000668004, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceExtendedFlagsFeaturesKHR
    s(1000668005, 16, 24, true, &[Same(8, 16, 8)]), // VkImageStencilUsage2CreateInfoKHR
    s(1000668006, 16, 24, true, &[Same(8, 16, 8)]), // VkSharedPresentSurfaceCapabilities2KHR
    s(1000672000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceShaderOCPMicroscalingTypesFeaturesEXT
    s(1000673000, 24, 32, true, &[Same(8, 16, 16)]), // VkPhysicalDeviceShaderMixedFloatDotProductFeaturesVALVE
    s(1000674000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceThrottleHintFeaturesSEC
    s(1000674001, 12, 24, true, &[Same(8, 16, 4)]), // VkThrottleHintSubmitInfoSEC
    s(1000676000, 12, 24, true, &[Same(8, 16, 4)]), // VkDataGraphPipelineNeuralStatisticsCreateInfoARM
    s(1000676001, 12, 24, true, &[Same(8, 16, 4)]), // VkDataGraphPipelineSessionNeuralStatisticsCreateInfoARM
    s(1000676002, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceDataGraphNeuralAcceleratorStatisticsFeaturesARM
    s(1000678000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePrimitiveRestartIndexFeaturesEXT
    s(1000687000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceImageTilingControlFeaturesEXT
    s(1000687001, 12, 24, true, &[Same(8, 16, 4)]), // VkImageTilingControlCreateInfoEXT
    s(1000689000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceCooperativeMatrixDecodeVectorFeaturesNV
    s(1000707000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDevicePrivateDataBaseHandleFeaturesNV
    s(1000708000, 20, 32, true, &[Same(8, 16, 12)]), // VkPhysicalDeviceInfoPropertiesINTEL
    s(1000709000, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceBufferDeviceAddressAllocationAlignmentFeaturesVALVE
    s(1000709001, 12, 24, true, &[Same(8, 16, 4)]), // VkPhysicalDeviceBufferDeviceAddressAllocationAlignmentPropertiesVALVE
    s(1000709002, 12, 24, true, &[Same(8, 16, 4)]), // VkBufferDeviceAddressAlignmentAllocateInfoVALVE
    s(0, 28, 48, true, &[Address(8, 16), Same(12, 24, 4), Address(16, 32), Same(20, 40, 8)]), // VkApplicationInfo
    s(0, 32, 48, false, &[Same(0, 0, 4), Inner(4, 8, 251, 1)]), // VkAttachmentSampleLocationsEXT
    s(0, 8, 16, true, &[]), // VkBaseOutStructure
    s(0, 16, 24, false, &[Same(0, 0, 12), Address(12, 16)]), // VkCoarseSampleOrderCustomNV
    s(0, 20, 24, false, &[Same(0, 0, 8), Structures(8, 8, 30, One), Same(12, 16, 8)]), // VkDescriptorMappingSourceConstantOffsetEXT
    s(0, 40, 48, false, &[Same(0, 0, 16), Structures(16, 16, 30, One), Same(20, 24, 20)]), // VkDescriptorMappingSourceIndirectIndexArrayEXT
    s(0, 48, 56, false, &[Same(0, 0, 20), Structures(20, 24, 30, One), Same(24, 32, 24)]), // VkDescriptorMappingSourceIndirectIndexEXT
    s(0, 40, 48, false, &[Same(0, 0, 16), Structures(16, 16, 30, One), Same(20, 24, 20)]), // VkDescriptorMappingSourcePushIndexEXT
    s(0, 40, 48, false, &[Same(0, 0, 16), Structures(16, 16, 30, One), Same(20, 24, 20)]), // VkDescriptorMappingSourceShaderRecordIndexEXT
    s(0, 20, 24, false, &[Same(0, 0, 16), Address(16, 16)]), // VkDescriptorSetLayoutBinding
    s(0, 24, 32, false, &[Same(0, 0, 16), Size(16, 16), Size(20, 24)]), // VkDescriptorUpdateTemplateEntry
    s(0, 40, 48, false, &[Same(0, 0, 8), Address(8, 8), Same(12, 16, 28)]), // VkDisplayPropertiesKHR
    s(0, 120, 136, false, &[Inner(0, 0, 319, 1), Inner(88, 96, 320, 1)]), // VkGeometryDataNV
    s(0, 8, 16, false, &[Address(0, 0), Size(4, 8)]), // VkHostAddressRangeConstEXT
    s(0, 8, 16, false, &[Address(0, 0), Size(4, 8)]), // VkHostAddressRangeEXT
    s(0, 20, 32, false, &[Address(0, 0), Address(4, 8), Same(8, 16, 8), Address(16, 24)]), // VkLayerSettingEXT
    s(0, 8, 16, false, &[Same(0, 0, 4), Address(4, 8)]), // VkMutableDescriptorTypeListEXT
    s(0, 16, 16, false, &[Same(0, 0, 4), Choice(0, &[(0, Same(8, 8, 4)), (1, Same(8, 8, 8)), (2, Same(8, 8, 4)), (3, Same(8, 8, 4)), (4, Address(8, 8))])]), // VkPerformanceValueINTEL
    s(0, 496, 504, false, &[Same(0, 0, 300), Size(300, 304), Same(304, 312, 192)]), // VkPhysicalDeviceLimits
    s(0, 816, 824, false, &[Same(0, 0, 292), Inner(296, 296, 1063, 1), Same(792, 800, 20)]), // VkPhysicalDeviceProperties
    s(0, 8, 16, false, &[Size(0, 0), Address(4, 8)]), // VkPipelineBinaryDataKHR
    s(0, 12, 24, false, &[Same(0, 0, 4), Structures(4, 8, 795, At(0)), Structures(8, 16, 1065, At(0))]), // VkPipelineBinaryKeysAndDataKHR
    s(0, 8, 16, false, &[Same(0, 0, 4), Address(4, 8)]), // VkPresentRegionKHR
    s(0, 8, 16, false, &[Same(0, 0, 4), Address(4, 8)]), // VkShadingRatePaletteNV
    s(0, 16, 24, false, &[Same(0, 0, 12), Address(12, 16)]), // VkSparseBufferMemoryBindInfo
    s(0, 16, 24, false, &[Same(0, 0, 12), Address(12, 16)]), // VkSparseImageMemoryBindInfo
    s(0, 16, 24, false, &[Same(0, 0, 12), Address(12, 16)]), // VkSparseImageOpaqueMemoryBindInfo
    s(0, 16, 32, false, &[Same(0, 0, 4), Structures(4, 8, 1073, At(0)), Size(8, 16), Address(12, 24)]), // VkSpecializationInfo
    s(0, 12, 16, false, &[Same(0, 0, 8), Size(8, 8)]), // VkSpecializationMapEntry
    s(0, 40, 72, false, &[Same(0, 0, 12), Address(12, 16), Same(16, 24, 4), Address(20, 32), Address(24, 40), Address(28, 48), Same(32, 56, 4), Address(36, 64)]), // VkSubpassDescription
    s(0, 32, 48, false, &[Same(0, 0, 4), Inner(4, 8, 251, 1)]), // VkSubpassSampleLocationsEXT
];

const fn s(kind: u32, small: u16, large: u16, chained: bool, fields: &'static [Field]) -> Structure {
    Structure { kind, small, large, chained, fields }
}
}

mod functions {
use crate::vulkan::program32::{Argument, Argument::*, Count::*};

/// The arguments of the functions, in the order of their names
pub static FUNCTIONS: [(&str, &[Argument]); 765] = [
    ("vkAcquireDrmDisplayEXT", &[Object, Word, Long]),
    ("vkAcquireFullScreenExclusiveModeEXT", &[Object, Long]),
    ("vkAcquireNextImage2KHR", &[Object, In(109, One), Word]),
    ("vkAcquireNextImageKHR", &[Object, Long, Long, Long, Long, Word]),
    ("vkAcquirePerformanceConfigurationINTEL", &[Object, In(386, One), Word]),
    ("vkAcquireProfilingLockKHR", &[Object, In(199, One)]),
    ("vkAcquireWinrtDisplayNV", &[Object, Long]),
    ("vkAllocateCommandBuffers", &[Object, In(39, One), NewObjects(Member(1, 20))]),
    ("vkAllocateDescriptorSets", &[Object, In(33, One), Word]),
    ("vkAllocateMemory", &[Object, In(4, One), Word, Word]),
    ("vkAntiLagUpdateAMD", &[Object, In(780, One)]),
    ("vkBeginCommandBuffer", &[Object, In(41, One)]),
    ("vkBindAccelerationStructureMemoryNV", &[Object, Word, In(321, Value(1))]),
    ("vkBindBufferMemory", &[Object, Long, Long, Long]),
    ("vkBindBufferMemory2", &[Object, Word, In(297, Value(1))]),
    ("vkBindBufferMemory2KHR", &[Object, Word, In(297, Value(1))]),
    ("vkBindDataGraphPipelineSessionMemoryARM", &[Object, Word, In(840, Value(1))]),
    ("vkBindImageMemory", &[Object, Long, Long, Long]),
    ("vkBindImageMemory2", &[Object, Word, In(298, Value(1))]),
    ("vkBindImageMemory2KHR", &[Object, Word, In(298, Value(1))]),
    ("vkBindOpticalFlowSessionImageNV", &[Object, Long, Word, Long, Word]),
    ("vkBindTensorMemoryARM", &[Object, Word, In(738, Value(1))]),
    ("vkBuildAccelerationStructuresKHR", &[Object, Long, Word, In(270, Value(2)), Addresses(None, Value(2))]),
    ("vkBuildMicromapsEXT", &[Object, Long, Word, In(669, Value(2))]),
    ("vkClearShaderInstrumentationMetricsARM", &[Object, Long]),
    ("vkCmdBeginConditionalRendering2EXT", &[Object, In(578, One)]),
    ("vkCmdBeginConditionalRenderingEXT", &[Object, In(152, One)]),
    ("vkCmdBeginCustomResolveEXT", &[Object, In(994, One)]),
    ("vkCmdBeginDebugUtilsLabelEXT", &[Object, In(219, One)]),
    ("vkCmdBeginGpaSampleAMD", &[Object, Long, In(226, One), Word]),
    ("vkCmdBeginGpaSessionAMD", &[Object, Long]),
    ("vkCmdBeginPerTileExecutionQCOM", &[Object, In(539, One)]),
    ("vkCmdBeginQuery", &[Object, Long, Word, Word]),
    ("vkCmdBeginQueryIndexedEXT", &[Object, Long, Word, Word, Word]),
    ("vkCmdBeginRenderPass", &[Object, In(42, One), Word]),
    ("vkCmdBeginRenderPass2", &[Object, In(42, One), In(183, One)]),
    ("vkCmdBeginRenderPass2KHR", &[Object, In(42, One), In(183, One)]),
    ("vkCmdBeginRendering", &[Object, In(74, One)]),
    ("vkCmdBeginRenderingKHR", &[Object, In(74, One)]),
    ("vkCmdBeginShaderInstrumentationARM", &[Object, Long]),
    ("vkCmdBeginTransformFeedback2EXT", &[Object, Word, Word, In(579, Value(2))]),
    ("vkCmdBeginTransformFeedbackEXT", &[Object, Word, Word, Word, Word]),
    ("vkCmdBindDescriptorBufferEmbeddedSamplers2EXT", &[Object, In(883, One)]),
    ("vkCmdBindDescriptorBufferEmbeddedSamplersEXT", &[Object, Word, Long, Word]),
    ("vkCmdBindDescriptorBuffersEXT", &[Object, Word, In(564, Value(1))]),
    ("vkCmdBindDescriptorSets", &[Object, Word, Long, Word, Word, Word, Word, Word]),
    ("vkCmdBindDescriptorSets2", &[Object, In(878, One)]),
    ("vkCmdBindDescriptorSets2KHR", &[Object, In(878, One)]),
    ("vkCmdBindIndexBuffer", &[Object, Long, Long, Word]),
    ("vkCmdBindIndexBuffer2", &[Object, Long, Long, Long, Word]),
    ("vkCmdBindIndexBuffer2KHR", &[Object, Long, Long, Long, Word]),
    ("vkCmdBindIndexBuffer3KHR", &[Object, In(573, One)]),
    ("vkCmdBindInvocationMaskHUAWEI", &[Object, Long, Word]),
    ("vkCmdBindPipeline", &[Object, Word, Long]),
    ("vkCmdBindPipelineShaderGroupNV", &[Object, Word, Long, Word]),
    ("vkCmdBindResourceHeapEXT", &[Object, In(234, One)]),
    ("vkCmdBindSamplerHeapEXT", &[Object, In(234, One)]),
    ("vkCmdBindShadersEXT", &[Object, Word, Word, Word]),
    ("vkCmdBindShadingRateImageNV", &[Object, Long, Word]),
    ("vkCmdBindTileMemoryQCOM", &[Object, In(888, One)]),
    ("vkCmdBindTransformFeedbackBuffers2EXT", &[Object, Word, Word, In(579, Value(2))]),
    ("vkCmdBindTransformFeedbackBuffersEXT", &[Object, Word, Word, Word, Word, Word]),
    ("vkCmdBindVertexBuffers", &[Object, Word, Word, Word, Word]),
    ("vkCmdBindVertexBuffers2", &[Object, Word, Word, Word, Word, Word, Word]),
    ("vkCmdBindVertexBuffers2EXT", &[Object, Word, Word, Word, Word, Word, Word]),
    ("vkCmdBindVertexBuffers3KHR", &[Object, Word, Word, In(574, Value(2))]),
    ("vkCmdBlitImage", &[Object, Long, Word, Long, Word, Word, Word, Word]),
    ("vkCmdBlitImage2", &[Object, In(607, One)]),
    ("vkCmdBlitImage2KHR", &[Object, In(607, One)]),
    ("vkCmdBuildAccelerationStructureNV", &[Object, In(326, One), Long, Long, Word, Long, Long, Long, Long]),
    ("vkCmdBuildAccelerationStructuresIndirectKHR", &[Object, Word, In(270, Value(1)), Word, Word, Addresses(None, Value(1))]),
    ("vkCmdBuildAccelerationStructuresKHR", &[Object, Word, In(270, Value(1)), Addresses(None, Value(1))]),
    ("vkCmdBuildClusterAccelerationStructureIndirectNV", &[Object, In(920, One)]),
    ("vkCmdBuildMicromapsEXT", &[Object, Word, In(669, Value(1))]),
    ("vkCmdBuildPartitionedAccelerationStructuresNV", &[Object, In(926, One)]),
    ("vkCmdClearAttachments", &[Object, Word, Word, Word, Word]),
    ("vkCmdClearColorImage", &[Object, Long, Word, Word, Word, Word]),
    ("vkCmdClearDepthStencilImage", &[Object, Long, Word, Word, Word, Word]),
    ("vkCmdConvertCooperativeVectorMatrixNV", &[Object, Word, In(812, Value(1))]),
    ("vkCmdCopyAccelerationStructureKHR", &[Object, In(278, One)]),
    ("vkCmdCopyAccelerationStructureNV", &[Object, Long, Long, Word]),
    ("vkCmdCopyAccelerationStructureToMemoryKHR", &[Object, In(279, One)]),
    ("vkCmdCopyBuffer", &[Object, Long, Long, Word, Word]),
    ("vkCmdCopyBuffer2", &[Object, In(603, One)]),
    ("vkCmdCopyBuffer2KHR", &[Object, In(603, One)]),
    ("vkCmdCopyBufferToImage", &[Object, Long, Long, Word, Word, Word]),
    ("vkCmdCopyBufferToImage2", &[Object, In(605, One)]),
    ("vkCmdCopyBufferToImage2KHR", &[Object, In(605, One)]),
    ("vkCmdCopyGpaSessionResultsAMD", &[Object, Long]),
    ("vkCmdCopyImage", &[Object, Long, Word, Long, Word, Word, Word]),
    ("vkCmdCopyImage2", &[Object, In(604, One)]),
    ("vkCmdCopyImage2KHR", &[Object, In(604, One)]),
    ("vkCmdCopyImageToBuffer", &[Object, Long, Word, Long, Word, Word]),
    ("vkCmdCopyImageToBuffer2", &[Object, In(606, One)]),
    ("vkCmdCopyImageToBuffer2KHR", &[Object, In(606, One)]),
    ("vkCmdCopyImageToMemoryKHR", &[Object, In(569, One)]),
    ("vkCmdCopyMemoryIndirectKHR", &[Object, In(891, One)]),
    ("vkCmdCopyMemoryIndirectNV", &[Object, Long, Word, Word]),
    ("vkCmdCopyMemoryKHR", &[Object, In(567, One)]),
    ("vkCmdCopyMemoryToAccelerationStructureKHR", &[Object, In(280, One)]),
    ("vkCmdCopyMemoryToImageIndirectKHR", &[Object, In(892, One)]),
    ("vkCmdCopyMemoryToImageIndirectNV", &[Object, Long, Word, Word, Long, Word, Word]),
    ("vkCmdCopyMemoryToImageKHR", &[Object, In(569, One)]),
    ("vkCmdCopyMemoryToMicromapEXT", &[Object, In(673, One)]),
    ("vkCmdCopyMicromapEXT", &[Object, In(671, One)]),
    ("vkCmdCopyMicromapToMemoryEXT", &[Object, In(672, One)]),
    ("vkCmdCopyQueryPoolResults", &[Object, Long, Word, Word, Long, Long, Long, Word]),
    ("vkCmdCopyQueryPoolResultsToMemoryKHR", &[Object, Long, Word, Word, Word, Word, Word]),
    ("vkCmdCopyTensorARM", &[Object, In(747, One)]),
    ("vkCmdDebugMarkerBeginEXT", &[Object, In(64, One)]),
    ("vkCmdDebugMarkerEndEXT", &[Object]),
    ("vkCmdDebugMarkerInsertEXT", &[Object, In(64, One)]),
    ("vkCmdDecompressMemoryEXT", &[Object, In(893, One)]),
    ("vkCmdDecompressMemoryIndirectCountEXT", &[Object, Long, Long, Long, Word, Word]),
    ("vkCmdDecompressMemoryIndirectCountNV", &[Object, Long, Long, Word]),
    ("vkCmdDecompressMemoryNV", &[Object, Word, Word]),
    ("vkCmdDispatch", &[Object, Word, Word, Word]),
    ("vkCmdDispatchBase", &[Object, Word, Word, Word, Word, Word, Word]),
    ("vkCmdDispatchBaseKHR", &[Object, Word, Word, Word, Word, Word, Word]),
    ("vkCmdDispatchDataGraphARM", &[Object, Long, In(849, One)]),
    ("vkCmdDispatchIndirect", &[Object, Long, Long]),
    ("vkCmdDispatchIndirect2KHR", &[Object, In(577, One)]),
    ("vkCmdDispatchTileQCOM", &[Object, In(541, One)]),
    ("vkCmdDraw", &[Object, Word, Word, Word, Word]),
    ("vkCmdDrawClusterHUAWEI", &[Object, Word, Word, Word]),
    ("vkCmdDrawClusterIndirectHUAWEI", &[Object, Long, Long]),
    ("vkCmdDrawIndexed", &[Object, Word, Word, Word, Word, Word]),
    ("vkCmdDrawIndexedIndirect", &[Object, Long, Long, Word, Word]),
    ("vkCmdDrawIndexedIndirect2KHR", &[Object, In(575, One)]),
    ("vkCmdDrawIndexedIndirectCount", &[Object, Long, Long, Long, Long, Word, Word]),
    ("vkCmdDrawIndexedIndirectCount2KHR", &[Object, In(576, One)]),
    ("vkCmdDrawIndexedIndirectCountAMD", &[Object, Long, Long, Long, Long, Word, Word]),
    ("vkCmdDrawIndexedIndirectCountKHR", &[Object, Long, Long, Long, Long, Word, Word]),
    ("vkCmdDrawIndirect", &[Object, Long, Long, Word, Word]),
    ("vkCmdDrawIndirect2KHR", &[Object, In(575, One)]),
    ("vkCmdDrawIndirectByteCount2EXT", &[Object, Word, Word, In(579, One), Word, Word]),
    ("vkCmdDrawIndirectByteCountEXT", &[Object, Word, Word, Long, Long, Word, Word]),
    ("vkCmdDrawIndirectCount", &[Object, Long, Long, Long, Long, Word, Word]),
    ("vkCmdDrawIndirectCount2KHR", &[Object, In(576, One)]),
    ("vkCmdDrawIndirectCountAMD", &[Object, Long, Long, Long, Long, Word, Word]),
    ("vkCmdDrawIndirectCountKHR", &[Object, Long, Long, Long, Long, Word, Word]),
    ("vkCmdDrawMeshTasksEXT", &[Object, Word, Word, Word]),
    ("vkCmdDrawMeshTasksIndirect2EXT", &[Object, In(575, One)]),
    ("vkCmdDrawMeshTasksIndirectCount2EXT", &[Object, In(576, One)]),
    ("vkCmdDrawMeshTasksIndirectCountEXT", &[Object, Long, Long, Long, Long, Word, Word]),
    ("vkCmdDrawMeshTasksIndirectCountNV", &[Object, Long, Long, Long, Long, Word, Word]),
    ("vkCmdDrawMeshTasksIndirectEXT", &[Object, Long, Long, Word, Word]),
    ("vkCmdDrawMeshTasksIndirectNV", &[Object, Long, Long, Word, Word]),
    ("vkCmdDrawMeshTasksNV", &[Object, Word, Word]),
    ("vkCmdDrawMultiEXT", &[Object, Word, Word, Word, Word, Word]),
    ("vkCmdDrawMultiIndexedEXT", &[Object, Word, Word, Word, Word, Word, Word]),
    ("vkCmdEndConditionalRenderingEXT", &[Object]),
    ("vkCmdEndDebugUtilsLabelEXT", &[Object]),
    ("vkCmdEndGpaSampleAMD", &[Object, Long, Word]),
    ("vkCmdEndGpaSessionAMD", &[Object, Long]),
    ("vkCmdEndPerTileExecutionQCOM", &[Object, In(540, One)]),
    ("vkCmdEndQuery", &[Object, Long, Word]),
    ("vkCmdEndQueryIndexedEXT", &[Object, Long, Word, Word]),
    ("vkCmdEndRenderPass", &[Object]),
    ("vkCmdEndRenderPass2", &[Object, In(184, One)]),
    ("vkCmdEndRenderPass2KHR", &[Object, In(184, One)]),
    ("vkCmdEndRendering", &[Object]),
    ("vkCmdEndRendering2EXT", &[Object, In(986, One)]),
    ("vkCmdEndRendering2KHR", &[Object, In(986, One)]),
    ("vkCmdEndRenderingKHR", &[Object]),
    ("vkCmdEndShaderInstrumentationARM", &[Object]),
    ("vkCmdEndTransformFeedback2EXT", &[Object, Word, Word, In(579, Value(2))]),
    ("vkCmdEndTransformFeedbackEXT", &[Object, Word, Word, Word, Word]),
    ("vkCmdExecuteCommands", &[Object, Word, Objects(Value(1))]),
    ("vkCmdExecuteGeneratedCommandsEXT", &[Object, Word, In(932, One)]),
    ("vkCmdExecuteGeneratedCommandsNV", &[Object, Word, In(494, One)]),
    ("vkCmdFillBuffer", &[Object, Long, Long, Long, Word]),
    ("vkCmdFillMemoryKHR", &[Object, Word, Word, Word]),
    ("vkCmdInsertDebugUtilsLabelEXT", &[Object, In(219, One)]),
    ("vkCmdNextSubpass", &[Object, Word]),
    ("vkCmdNextSubpass2", &[Object, In(183, One), In(184, One)]),
    ("vkCmdNextSubpass2KHR", &[Object, In(183, One), In(184, One)]),
    ("vkCmdOpticalFlowExecuteNV", &[Object, Long, In(769, One)]),
    ("vkCmdPipelineBarrier", &[Object, Word, Word, Word, Word, In(45, Value(4)), Word, In(43, Value(6)), Word, In(44, Value(8))]),
    ("vkCmdPipelineBarrier2", &[Object, In(546, One)]),
    ("vkCmdPipelineBarrier2KHR", &[Object, In(546, One)]),
    ("vkCmdPreprocessGeneratedCommandsEXT", &[Object, In(932, One), Object]),
    ("vkCmdPreprocessGeneratedCommandsNV", &[Object, In(494, One)]),
    ("vkCmdPushConstants", &[Object, Long, Word, Word, Word, Word]),
    ("vkCmdPushConstants2", &[Object, In(879, One)]),
    ("vkCmdPushConstants2KHR", &[Object, In(879, One)]),
    ("vkCmdPushDataEXT", &[Object, In(235, One)]),
    ("vkCmdPushDescriptorSet", &[Object, Word, Long, Word, Word, In(34, Value(4))]),
    ("vkCmdPushDescriptorSet2", &[Object, In(880, One)]),
    ("vkCmdPushDescriptorSet2KHR", &[Object, In(880, One)]),
    ("vkCmdPushDescriptorSetKHR", &[Object, Word, Long, Word, Word, In(34, Value(4))]),
    ("vkCmdPushDescriptorSetWithTemplate", &[Object, Long, Long, Word, Word]),
    ("vkCmdPushDescriptorSetWithTemplate2", &[Object, In(881, One)]),
    ("vkCmdPushDescriptorSetWithTemplate2KHR", &[Object, In(881, One)]),
    ("vkCmdPushDescriptorSetWithTemplateKHR", &[Object, Long, Long, Word, Word]),
    ("vkCmdResetEvent", &[Object, Long, Word]),
    ("vkCmdResetEvent2", &[Object, Long, Long]),
    ("vkCmdResetEvent2KHR", &[Object, Long, Long]),
    ("vkCmdResetQueryPool", &[Object, Long, Word, Word]),
    ("vkCmdResolveImage", &[Object, Long, Word, Long, Word, Word, Word]),
    ("vkCmdResolveImage2", &[Object, In(608, One)]),
    ("vkCmdResolveImage2KHR", &[Object, In(608, One)]),
    ("vkCmdSetAlphaToCoverageEnableEXT", &[Object, Word]),
    ("vkCmdSetAlphaToOneEnableEXT", &[Object, Word]),
    ("vkCmdSetAttachmentFeedbackLoopEnableEXT", &[Object, Word]),
    ("vkCmdSetBlendConstants", &[Object, Word]),
    ("vkCmdSetCheckpointNV", &[Object, Word]),
    ("vkCmdSetCoarseSampleOrderNV", &[Object, Word, Word, In(1048, Value(2))]),
    ("vkCmdSetColorBlendAdvancedEXT", &[Object, Word, Word, Word]),
    ("vkCmdSetColorBlendEnableEXT", &[Object, Word, Word, Word]),
    ("vkCmdSetColorBlendEquationEXT", &[Object, Word, Word, Word]),
    ("vkCmdSetColorWriteEnableEXT", &[Object, Word, Word]),
    ("vkCmdSetColorWriteMaskEXT", &[Object, Word, Word, Word]),
    ("vkCmdSetComputeOccupancyPriorityNV", &[Object, In(1014, One)]),
    ("vkCmdSetConservativeRasterizationModeEXT", &[Object, Word]),
    ("vkCmdSetCoverageModulationModeNV", &[Object, Word]),
    ("vkCmdSetCoverageModulationTableEnableNV", &[Object, Word]),
    ("vkCmdSetCoverageModulationTableNV", &[Object, Word, Word]),
    ("vkCmdSetCoverageReductionModeNV", &[Object, Word]),
    ("vkCmdSetCoverageToColorEnableNV", &[Object, Word]),
    ("vkCmdSetCoverageToColorLocationNV", &[Object, Word]),
    ("vkCmdSetCullMode", &[Object, Word]),
    ("vkCmdSetCullModeEXT", &[Object, Word]),
    ("vkCmdSetDepthBias", &[Object, Word, Word, Word]),
    ("vkCmdSetDepthBias2EXT", &[Object, In(506, One)]),
    ("vkCmdSetDepthBiasEnable", &[Object, Word]),
    ("vkCmdSetDepthBiasEnableEXT", &[Object, Word]),
    ("vkCmdSetDepthBounds", &[Object, Word, Word]),
    ("vkCmdSetDepthBoundsTestEnable", &[Object, Word]),
    ("vkCmdSetDepthBoundsTestEnableEXT", &[Object, Word]),
    ("vkCmdSetDepthClampEnableEXT", &[Object, Word]),
    ("vkCmdSetDepthClampRangeEXT", &[Object, Word, Word]),
    ("vkCmdSetDepthClipEnableEXT", &[Object, Word]),
    ("vkCmdSetDepthClipNegativeOneToOneEXT", &[Object, Word]),
    ("vkCmdSetDepthCompareOp", &[Object, Word]),
    ("vkCmdSetDepthCompareOpEXT", &[Object, Word]),
    ("vkCmdSetDepthTestEnable", &[Object, Word]),
    ("vkCmdSetDepthTestEnableEXT", &[Object, Word]),
    ("vkCmdSetDepthWriteEnable", &[Object, Word]),
    ("vkCmdSetDepthWriteEnableEXT", &[Object, Word]),
    ("vkCmdSetDescriptorBufferOffsets2EXT", &[Object, In(882, One)]),
    ("vkCmdSetDescriptorBufferOffsetsEXT", &[Object, Word, Long, Word, Word, Word, Word]),
    ("vkCmdSetDeviceMask", &[Object, Word]),
    ("vkCmdSetDeviceMaskKHR", &[Object, Word]),
    ("vkCmdSetDiscardRectangleEXT", &[Object, Word, Word, Word]),
    ("vkCmdSetDiscardRectangleEnableEXT", &[Object, Word]),
    ("vkCmdSetDiscardRectangleModeEXT", &[Object, Word]),
    ("vkCmdSetDispatchParametersARM", &[Object, In(694, One)]),
    ("vkCmdSetEvent", &[Object, Long, Word]),
    ("vkCmdSetEvent2", &[Object, Long, In(546, One)]),
    ("vkCmdSetEvent2KHR", &[Object, Long, In(546, One)]),
    ("vkCmdSetExclusiveScissorEnableNV", &[Object, Word, Word, Word]),
    ("vkCmdSetExclusiveScissorNV", &[Object, Word, Word, Word]),
    ("vkCmdSetExtraPrimitiveOverestimationSizeEXT", &[Object, Word]),
    ("vkCmdSetFragmentShadingRateEnumNV", &[Object, Word, Word]),
    ("vkCmdSetFragmentShadingRateKHR", &[Object, Word, Word]),
    ("vkCmdSetFrontFace", &[Object, Word]),
    ("vkCmdSetFrontFaceEXT", &[Object, Word]),
    ("vkCmdSetLineRasterizationModeEXT", &[Object, Word]),
    ("vkCmdSetLineStipple", &[Object, Word, Word]),
    ("vkCmdSetLineStippleEXT", &[Object, Word, Word]),
    ("vkCmdSetLineStippleEnableEXT", &[Object, Word]),
    ("vkCmdSetLineStippleKHR", &[Object, Word, Word]),
    ("vkCmdSetLineWidth", &[Object, Word]),
    ("vkCmdSetLogicOpEXT", &[Object, Word]),
    ("vkCmdSetLogicOpEnableEXT", &[Object, Word]),
    ("vkCmdSetPatchControlPointsEXT", &[Object, Word]),
    ("vkCmdSetPerformanceMarkerINTEL", &[Object, In(383, One)]),
    ("vkCmdSetPerformanceOverrideINTEL", &[Object, In(385, One)]),
    ("vkCmdSetPerformanceStreamMarkerINTEL", &[Object, In(384, One)]),
    ("vkCmdSetPolygonModeEXT", &[Object, Word]),
    ("vkCmdSetPrimitiveRestartEnable", &[Object, Word]),
    ("vkCmdSetPrimitiveRestartEnableEXT", &[Object, Word]),
    ("vkCmdSetPrimitiveRestartIndexEXT", &[Object, Word]),
    ("vkCmdSetPrimitiveTopology", &[Object, Word]),
    ("vkCmdSetPrimitiveTopologyEXT", &[Object, Word]),
    ("vkCmdSetProvokingVertexModeEXT", &[Object, Word]),
    ("vkCmdSetRasterizationSamplesEXT", &[Object, Word]),
    ("vkCmdSetRasterizationStreamEXT", &[Object, Word]),
    ("vkCmdSetRasterizerDiscardEnable", &[Object, Word]),
    ("vkCmdSetRasterizerDiscardEnableEXT", &[Object, Word]),
    ("vkCmdSetRayTracingPipelineStackSizeKHR", &[Object, Word]),
    ("vkCmdSetRenderingAttachmentLocations", &[Object, In(408, One)]),
    ("vkCmdSetRenderingAttachmentLocationsKHR", &[Object, In(408, One)]),
    ("vkCmdSetRenderingInputAttachmentIndices", &[Object, In(409, One)]),
    ("vkCmdSetRenderingInputAttachmentIndicesKHR", &[Object, In(409, One)]),
    ("vkCmdSetRepresentativeFragmentTestEnableNV", &[Object, Word]),
    ("vkCmdSetSampleLocationsEXT", &[Object, In(251, One)]),
    ("vkCmdSetSampleLocationsEnableEXT", &[Object, Word]),
    ("vkCmdSetSampleMaskEXT", &[Object, Word, Word]),
    ("vkCmdSetScissor", &[Object, Word, Word, Word]),
    ("vkCmdSetScissorWithCount", &[Object, Word, Word]),
    ("vkCmdSetScissorWithCountEXT", &[Object, Word, Word]),
    ("vkCmdSetShadingRateImageEnableNV", &[Object, Word]),
    ("vkCmdSetStencilCompareMask", &[Object, Word, Word]),
    ("vkCmdSetStencilOp", &[Object, Word, Word, Word, Word, Word]),
    ("vkCmdSetStencilOpEXT", &[Object, Word, Word, Word, Word, Word]),
    ("vkCmdSetStencilReference", &[Object, Word, Word]),
    ("vkCmdSetStencilTestEnable", &[Object, Word]),
    ("vkCmdSetStencilTestEnableEXT", &[Object, Word]),
    ("vkCmdSetStencilWriteMask", &[Object, Word, Word]),
    ("vkCmdSetTessellationDomainOriginEXT", &[Object, Word]),
    ("vkCmdSetVertexInputEXT", &[Object, Word, In(632, Value(1)), Word, In(633, Value(3))]),
    ("vkCmdSetViewport", &[Object, Word, Word, Word]),
    ("vkCmdSetViewportShadingRatePaletteNV", &[Object, Word, Word, In(1068, Value(2))]),
    ("vkCmdSetViewportSwizzleNV", &[Object, Word, Word, Word]),
    ("vkCmdSetViewportWScalingEnableNV", &[Object, Word]),
    ("vkCmdSetViewportWScalingNV", &[Object, Word, Word, Word]),
    ("vkCmdSetViewportWithCount", &[Object, Word, Word]),
    ("vkCmdSetViewportWithCountEXT", &[Object, Word, Word]),
    ("vkCmdSubpassShadingHUAWEI", &[Object]),
    ("vkCmdTraceRaysIndirect2KHR", &[Object, Long]),
    ("vkCmdTraceRaysIndirectKHR", &[Object, Word, Word, Word, Word, Long]),
    ("vkCmdTraceRaysKHR", &[Object, Word, Word, Word, Word, Word, Word, Word]),
    ("vkCmdTraceRaysNV", &[Object, Long, Long, Long, Long, Long, Long, Long, Long, Long, Long, Long, Word, Word, Word]),
    ("vkCmdUpdateBuffer", &[Object, Long, Long, Long, Word]),
    ("vkCmdUpdateMemoryKHR", &[Object, Word, Word, Long, Word]),
    ("vkCmdUpdatePipelineIndirectBufferNV", &[Object, Word, Long]),
    ("vkCmdWaitEvents", &[Object, Word, Word, Word, Word, Word, In(45, Value(5)), Word, In(43, Value(7)), Word, In(44, Value(9))]),
    ("vkCmdWaitEvents2", &[Object, Word, Word, In(546, Value(1))]),
    ("vkCmdWaitEvents2KHR", &[Object, Word, Word, In(546, Value(1))]),
    ("vkCmdWriteAccelerationStructuresPropertiesKHR", &[Object, Word, Word, Word, Long, Word]),
    ("vkCmdWriteAccelerationStructuresPropertiesNV", &[Object, Word, Word, Word, Long, Word]),
    ("vkCmdWriteBufferMarker2AMD", &[Object, Long, Long, Long, Word]),
    ("vkCmdWriteBufferMarkerAMD", &[Object, Word, Long, Long, Word]),
    ("vkCmdWriteMarkerToMemoryAMD", &[Object, In(580, One)]),
    ("vkCmdWriteMicromapsPropertiesEXT", &[Object, Word, Word, Word, Long, Word]),
    ("vkCmdWriteTimestamp", &[Object, Word, Long, Word]),
    ("vkCmdWriteTimestamp2", &[Object, Long, Long, Word]),
    ("vkCmdWriteTimestamp2KHR", &[Object, Long, Long, Word]),
    ("vkCompileDeferredNV", &[Object, Long, Word]),
    ("vkConvertCooperativeVectorMatrixNV", &[Object, In(812, One)]),
    ("vkCopyAccelerationStructureKHR", &[Object, Long, In(278, One)]),
    ("vkCopyAccelerationStructureToMemoryKHR", &[Object, Long, In(279, One)]),
    ("vkCopyImageToImage", &[Object, In(470, One)]),
    ("vkCopyImageToImageEXT", &[Object, In(470, One)]),
    ("vkCopyImageToMemory", &[Object, In(467, One)]),
    ("vkCopyImageToMemoryEXT", &[Object, In(467, One)]),
    ("vkCopyMemoryToAccelerationStructureKHR", &[Object, Long, In(280, One)]),
    ("vkCopyMemoryToImage", &[Object, In(468, One)]),
    ("vkCopyMemoryToImageEXT", &[Object, In(468, One)]),
    ("vkCopyMemoryToMicromapEXT", &[Object, Long, In(673, One)]),
    ("vkCopyMicromapEXT", &[Object, Long, In(671, One)]),
    ("vkCopyMicromapToMemoryEXT", &[Object, Long, In(672, One)]),
    ("vkCreateAccelerationStructure2KHR", &[Object, In(581, One), Word, Word]),
    ("vkCreateAccelerationStructureKHR", &[Object, In(285, One), Word, Word]),
    ("vkCreateAccelerationStructureNV", &[Object, In(317, One), Word, Word]),
    ("vkCreateBuffer", &[Object, In(11, One), Word, Word]),
    ("vkCreateBufferView", &[Object, In(12, One), Word, Word]),
    ("vkCreateCommandPool", &[Object, In(38, One), Word, Word]),
    ("vkCreateComputePipelines", &[Object, Long, Word, In(28, Value(2)), Word, Word]),
    ("vkCreateDataGraphPipelineSessionARM", &[Object, In(836, One), Word, Word]),
    ("vkCreateDataGraphPipelinesARM", &[Object, Long, Long, Word, In(835, Value(3)), Word, Word]),
    ("vkCreateDebugReportCallbackEXT", &[Object, In(60, One), Word, Word]),
    ("vkCreateDebugUtilsMessengerEXT", &[Object, In(221, One), Word, Word]),
    ("vkCreateDeferredOperationKHR", &[Object, Word, Word]),
    ("vkCreateDescriptorPool", &[Object, In(32, One), Word, Word]),
    ("vkCreateDescriptorSetLayout", &[Object, In(31, One), Word, Word]),
    ("vkCreateDescriptorUpdateTemplate", &[Object, In(156, One), Word, Word]),
    ("vkCreateDescriptorUpdateTemplateKHR", &[Object, In(156, One), Word, Word]),
    ("vkCreateDevice", &[Object, In(2, One), Word, NewObjects(One)]),
    ("vkCreateDisplayModeKHR", &[Object, Long, In(56, One), Word, Word]),
    ("vkCreateDisplayPlaneSurfaceKHR", &[Object, In(57, One), Word, Word]),
    ("vkCreateEvent", &[Object, In(9, One), Word, Word]),
    ("vkCreateExternalComputeQueueNV", &[Object, In(898, One), Word, NewObjects(One)]),
    ("vkCreateFence", &[Object, In(7, One), Word, Word]),
    ("vkCreateFramebuffer", &[Object, In(36, One), Word, Word]),
    ("vkCreateGpaSessionAMD", &[Object, In(227, One), Word, Word]),
    ("vkCreateGraphicsPipelines", &[Object, Long, Word, In(27, Value(2)), Word, Word]),
    ("vkCreateHeadlessSurfaceEXT", &[Object, In(445, One), Word, Word]),
    ("vkCreateImage", &[Object, In(13, One), Word, Word]),
    ("vkCreateImageView", &[Object, In(14, One), Word, Word]),
    ("vkCreateIndirectCommandsLayoutEXT", &[Object, In(933, One), Word, Word]),
    ("vkCreateIndirectCommandsLayoutNV", &[Object, In(493, One), Word, Word]),
    ("vkCreateIndirectExecutionSetEXT", &[Object, In(931, One), Word, Word]),
    ("vkCreateInstance", &[In(0, One), Word, NewObjects(One)]),
    ("vkCreateMicromapEXT", &[Object, In(676, One), Word, Word]),
    ("vkCreateOpticalFlowSessionNV", &[Object, In(768, One), Word, Word]),
    ("vkCreatePipelineBinariesKHR", &[Object, In(793, One), Word, InOut(801, One)]),
    ("vkCreatePipelineCache", &[Object, In(16, One), Word, Word]),
    ("vkCreatePipelineLayout", &[Object, In(29, One), Word, Word]),
    ("vkCreatePrivateDataSlot", &[Object, In(524, One), Word, Word]),
    ("vkCreatePrivateDataSlotEXT", &[Object, In(524, One), Word, Word]),
    ("vkCreateQueryPool", &[Object, In(10, One), Word, Word]),
    ("vkCreateRayTracingPipelinesKHR", &[Object, Long, Long, Word, In(283, Value(3)), Word, Word]),
    ("vkCreateRayTracingPipelinesNV", &[Object, Long, Word, In(316, Value(2)), Word, Word]),
    ("vkCreateRenderPass", &[Object, In(37, One), Word, Word]),
    ("vkCreateRenderPass2", &[Object, In(182, One), Word, Word]),
    ("vkCreateRenderPass2KHR", &[Object, In(182, One), Word, Word]),
    ("vkCreateSampler", &[Object, In(30, One), Word, Word]),
    ("vkCreateSamplerYcbcrConversion", &[Object, In(291, One), Word, Word]),
    ("vkCreateSamplerYcbcrConversionKHR", &[Object, In(291, One), Word, Word]),
    ("vkCreateSemaphore", &[Object, In(8, One), Word, Word]),
    ("vkCreateShaderInstrumentationARM", &[Object, In(975, One), Word, Word]),
    ("vkCreateShaderModule", &[Object, In(15, One), Word, Word]),
    ("vkCreateShadersEXT", &[Object, Word, In(791, Value(1)), Word, Word]),
    ("vkCreateSharedSwapchainsKHR", &[Object, Word, In(54, Value(1)), Word, Word]),
    ("vkCreateSwapchainKHR", &[Object, In(54, One), Word, Word]),
    ("vkCreateTensorARM", &[Object, In(736, One), Word, Word]),
    ("vkCreateTensorViewARM", &[Object, In(737, One), Word, Word]),
    ("vkCreateValidationCacheEXT", &[Object, In(305, One), Word, Word]),
    ("vkCreateWin32SurfaceKHR", &[Object, In(59, One), Word, Word]),
    ("vkDebugMarkerSetObjectNameEXT", &[Object, In(62, One)]),
    ("vkDebugMarkerSetObjectTagEXT", &[Object, In(63, One)]),
    ("vkDebugReportMessageEXT", &[Object, Word, Word, Long, Word, Word, Word, Word]),
    ("vkDeferredOperationJoinKHR", &[Object, Long]),
    ("vkDestroyAccelerationStructureKHR", &[Object, Long, Word]),
    ("vkDestroyAccelerationStructureNV", &[Object, Long, Word]),
    ("vkDestroyBuffer", &[Object, Long, Word]),
    ("vkDestroyBufferView", &[Object, Long, Word]),
    ("vkDestroyCommandPool", &[Object, Long, Word]),
    ("vkDestroyDataGraphPipelineSessionARM", &[Object, Long, Word]),
    ("vkDestroyDebugReportCallbackEXT", &[Object, Long, Word]),
    ("vkDestroyDebugUtilsMessengerEXT", &[Object, Long, Word]),
    ("vkDestroyDeferredOperationKHR", &[Object, Long, Word]),
    ("vkDestroyDescriptorPool", &[Object, Long, Word]),
    ("vkDestroyDescriptorSetLayout", &[Object, Long, Word]),
    ("vkDestroyDescriptorUpdateTemplate", &[Object, Long, Word]),
    ("vkDestroyDescriptorUpdateTemplateKHR", &[Object, Long, Word]),
    ("vkDestroyDevice", &[Object, Word]),
    ("vkDestroyEvent", &[Object, Long, Word]),
    ("vkDestroyExternalComputeQueueNV", &[Object, Object, Word]),
    ("vkDestroyFence", &[Object, Long, Word]),
    ("vkDestroyFramebuffer", &[Object, Long, Word]),
    ("vkDestroyGpaSessionAMD", &[Object, Long, Word]),
    ("vkDestroyImage", &[Object, Long, Word]),
    ("vkDestroyImageView", &[Object, Long, Word]),
    ("vkDestroyIndirectCommandsLayoutEXT", &[Object, Long, Word]),
    ("vkDestroyIndirectCommandsLayoutNV", &[Object, Long, Word]),
    ("vkDestroyIndirectExecutionSetEXT", &[Object, Long, Word]),
    ("vkDestroyInstance", &[Object, Word]),
    ("vkDestroyMicromapEXT", &[Object, Long, Word]),
    ("vkDestroyOpticalFlowSessionNV", &[Object, Long, Word]),
    ("vkDestroyPipeline", &[Object, Long, Word]),
    ("vkDestroyPipelineBinaryKHR", &[Object, Long, Word]),
    ("vkDestroyPipelineCache", &[Object, Long, Word]),
    ("vkDestroyPipelineLayout", &[Object, Long, Word]),
    ("vkDestroyPrivateDataSlot", &[Object, Long, Word]),
    ("vkDestroyPrivateDataSlotEXT", &[Object, Long, Word]),
    ("vkDestroyQueryPool", &[Object, Long, Word]),
    ("vkDestroyRenderPass", &[Object, Long, Word]),
    ("vkDestroySampler", &[Object, Long, Word]),
    ("vkDestroySamplerYcbcrConversion", &[Object, Long, Word]),
    ("vkDestroySamplerYcbcrConversionKHR", &[Object, Long, Word]),
    ("vkDestroySemaphore", &[Object, Long, Word]),
    ("vkDestroyShaderEXT", &[Object, Long, Word]),
    ("vkDestroyShaderInstrumentationARM", &[Object, Long, Word]),
    ("vkDestroyShaderModule", &[Object, Long, Word]),
    ("vkDestroySurfaceKHR", &[Object, Long, Word]),
    ("vkDestroySwapchainKHR", &[Object, Long, Word]),
    ("vkDestroyTensorARM", &[Object, Long, Word]),
    ("vkDestroyTensorViewARM", &[Object, Long, Word]),
    ("vkDestroyValidationCacheEXT", &[Object, Long, Word]),
    ("vkDeviceWaitIdle", &[Object]),
    ("vkDisplayPowerControlEXT", &[Object, Long, In(159, One)]),
    ("vkEndCommandBuffer", &[Object]),
    ("vkEnumerateDeviceExtensionProperties", &[Object, Word, Word, Word]),
    ("vkEnumerateDeviceLayerProperties", &[Object, Word, Word]),
    ("vkEnumerateInstanceExtensionProperties", &[Word, Word, Word]),
    ("vkEnumerateInstanceLayerProperties", &[Word, Word]),
    ("vkEnumerateInstanceVersion", &[Word]),
    ("vkEnumeratePhysicalDeviceGroups", &[Object, Word, InOut(122, Through(1))]),
    ("vkEnumeratePhysicalDeviceGroupsKHR", &[Object, Word, InOut(122, Through(1))]),
    ("vkEnumeratePhysicalDeviceQueueFamilyPerformanceCountersByRegionARM", &[Object, Word, Word, InOut(970, Through(2)), InOut(971, Through(2))]),
    ("vkEnumeratePhysicalDeviceQueueFamilyPerformanceQueryCountersKHR", &[Object, Word, Word, InOut(200, Through(2)), InOut(201, Through(2))]),
    ("vkEnumeratePhysicalDeviceShaderInstrumentationMetricsARM", &[Object, Word, InOut(976, Through(1))]),
    ("vkEnumeratePhysicalDevices", &[Object, Word, NewObjects(Through(1))]),
    ("vkFlushMappedMemoryRanges", &[Object, Word, In(5, Value(1))]),
    ("vkFreeCommandBuffers", &[Object, Long, Word, Objects(Value(2))]),
    ("vkFreeDescriptorSets", &[Object, Long, Word, Word]),
    ("vkFreeMemory", &[Object, Long, Word]),
    ("vkGetAccelerationStructureBuildSizesKHR", &[Object, Word, In(270, One), Word, InOut(287, One)]),
    ("vkGetAccelerationStructureDeviceAddressKHR", &[Object, In(271, One)]),
    ("vkGetAccelerationStructureHandleNV", &[Object, Long, Word, Word]),
    ("vkGetAccelerationStructureMemoryRequirementsNV", &[Object, In(323, One), InOut(263, One)]),
    ("vkGetAccelerationStructureOpaqueCaptureDescriptorDataEXT", &[Object, In(562, One), Word]),
    ("vkGetBufferDeviceAddress", &[Object, In(424, One)]),
    ("vkGetBufferDeviceAddressEXT", &[Object, In(424, One)]),
    ("vkGetBufferDeviceAddressKHR", &[Object, In(424, One)]),
    ("vkGetBufferMemoryRequirements", &[Object, Long, Word]),
    ("vkGetBufferMemoryRequirements2", &[Object, In(260, One), InOut(263, One)]),
    ("vkGetBufferMemoryRequirements2KHR", &[Object, In(260, One), InOut(263, One)]),
    ("vkGetBufferOpaqueCaptureAddress", &[Object, In(424, One)]),
    ("vkGetBufferOpaqueCaptureAddressKHR", &[Object, In(424, One)]),
    ("vkGetBufferOpaqueCaptureDescriptorDataEXT", &[Object, In(558, One), Word]),
    ("vkGetCalibratedTimestampsEXT", &[Object, Word, In(344, Value(1)), Word, Word]),
    ("vkGetCalibratedTimestampsKHR", &[Object, Word, In(344, Value(1)), Word, Word]),
    ("vkGetClusterAccelerationStructureBuildSizesNV", &[Object, In(919, One), InOut(287, One)]),
    ("vkGetDataGraphPipelineAvailablePropertiesARM", &[Object, In(844, One), Word, Word]),
    ("vkGetDataGraphPipelinePropertiesARM", &[Object, In(844, One), Word, InOut(843, Value(2))]),
    ("vkGetDataGraphPipelineSessionBindPointRequirementsARM", &[Object, In(846, One), Word, InOut(847, Through(2))]),
    ("vkGetDataGraphPipelineSessionMemoryRequirementsARM", &[Object, In(839, One), InOut(263, One)]),
    ("vkGetDeferredOperationMaxConcurrencyKHR", &[Object, Long]),
    ("vkGetDeferredOperationResultKHR", &[Object, Long]),
    ("vkGetDescriptorEXT", &[Object, In(557, One), Word, Word]),
    ("vkGetDescriptorSetLayoutBindingOffsetEXT", &[Object, Long, Word, Word]),
    ("vkGetDescriptorSetLayoutHostMappingInfoVALVE", &[Object, In(699, One), InOut(700, One)]),
    ("vkGetDescriptorSetLayoutSizeEXT", &[Object, Long, Word]),
    ("vkGetDescriptorSetLayoutSupport", &[Object, In(31, One), InOut(330, One)]),
    ("vkGetDescriptorSetLayoutSupportKHR", &[Object, In(31, One), InOut(330, One)]),
    ("vkGetDeviceAccelerationStructureCompatibilityKHR", &[Object, In(277, One), Word]),
    ("vkGetDeviceBufferMemoryRequirements", &[Object, In(687, One), InOut(263, One)]),
    ("vkGetDeviceBufferMemoryRequirementsKHR", &[Object, In(687, One), InOut(263, One)]),
    ("vkGetDeviceCombinedImageSamplerIndexNVX", &[Object, Long, Long]),
    ("vkGetDeviceFaultDebugInfoKHR", &[Object, InOut(945, One)]),
    ("vkGetDeviceFaultInfoEXT", &[Object, InOut(622, One), InOut(623, One)]),
    ("vkGetDeviceFaultReportsKHR", &[Object, Long, Word, InOut(944, Through(2))]),
    ("vkGetDeviceGroupPeerMemoryFeatures", &[Object, Word, Word, Word, Word]),
    ("vkGetDeviceGroupPeerMemoryFeaturesKHR", &[Object, Word, Word, Word, Word]),
    ("vkGetDeviceGroupPresentCapabilitiesKHR", &[Object, InOut(106, One)]),
    ("vkGetDeviceGroupSurfacePresentModes2EXT", &[Object, In(206, One), Word]),
    ("vkGetDeviceGroupSurfacePresentModesKHR", &[Object, Long, Word]),
    ("vkGetDeviceImageMemoryRequirements", &[Object, In(688, One), InOut(263, One)]),
    ("vkGetDeviceImageMemoryRequirementsKHR", &[Object, In(688, One), InOut(263, One)]),
    ("vkGetDeviceImageSparseMemoryRequirements", &[Object, In(688, One), Word, InOut(264, Through(2))]),
    ("vkGetDeviceImageSparseMemoryRequirementsKHR", &[Object, In(688, One), Word, InOut(264, Through(2))]),
    ("vkGetDeviceImageSubresourceLayout", &[Object, In(776, One), InOut(616, One)]),
    ("vkGetDeviceImageSubresourceLayoutKHR", &[Object, In(776, One), InOut(616, One)]),
    ("vkGetDeviceMemoryCommitment", &[Object, Long, Word]),
    ("vkGetDeviceMemoryOpaqueCaptureAddress", &[Object, In(449, One)]),
    ("vkGetDeviceMemoryOpaqueCaptureAddressKHR", &[Object, In(449, One)]),
    ("vkGetDeviceMicromapCompatibilityEXT", &[Object, In(670, One), Word]),
    ("vkGetDeviceProcAddr", &[Object, Word]),
    ("vkGetDeviceQueue", &[Object, Word, Word, NewObjects(One)]),
    ("vkGetDeviceQueue2", &[Object, In(259, One), NewObjects(One)]),
    ("vkGetDeviceSubpassShadingMaxWorkgroupSizeHUAWEI", &[Object, Long, Word]),
    ("vkGetDeviceTensorMemoryRequirementsARM", &[Object, In(746, One), InOut(263, One)]),
    ("vkGetDisplayModeProperties2KHR", &[Object, Long, Word, InOut(212, Through(2))]),
    ("vkGetDisplayModePropertiesKHR", &[Object, Long, Word, Word]),
    ("vkGetDisplayPlaneCapabilities2KHR", &[Object, In(213, One), InOut(214, One)]),
    ("vkGetDisplayPlaneCapabilitiesKHR", &[Object, Long, Word, Word]),
    ("vkGetDisplayPlaneSupportedDisplaysKHR", &[Object, Word, Word, Word]),
    ("vkGetDrmDisplayEXT", &[Object, Word, Word, Word]),
    ("vkGetDynamicRenderingTilePropertiesQCOM", &[Object, In(74, One), InOut(803, One)]),
    ("vkGetEventStatus", &[Object, Long]),
    ("vkGetExternalComputeQueueDataNV", &[Object, InOut(899, One), Word]),
    ("vkGetFenceFdKHR", &[Object, In(194, One), Word]),
    ("vkGetFenceStatus", &[Object, Long]),
    ("vkGetFenceWin32HandleKHR", &[Object, In(192, One), Word]),
    ("vkGetFramebufferTilePropertiesQCOM", &[Object, Long, Word, InOut(803, Through(2))]),
    ("vkGetGeneratedCommandsMemoryRequirementsEXT", &[Object, In(930, One), InOut(263, One)]),
    ("vkGetGeneratedCommandsMemoryRequirementsNV", &[Object, In(495, One), InOut(263, One)]),
    ("vkGetGpaDeviceClockInfoAMD", &[Object, InOut(230, One)]),
    ("vkGetGpaSessionResultsAMD", &[Object, Long, Word, SizeOut, Word]),
    ("vkGetGpaSessionStatusAMD", &[Object, Long]),
    ("vkGetImageDrmFormatModifierPropertiesEXT", &[Object, Long, InOut(303, One)]),
    ("vkGetImageMemoryRequirements", &[Object, Long, Word]),
    ("vkGetImageMemoryRequirements2", &[Object, In(261, One), InOut(263, One)]),
    ("vkGetImageMemoryRequirements2KHR", &[Object, In(261, One), InOut(263, One)]),
    ("vkGetImageOpaqueCaptureDataEXT", &[Object, Word, Word, InOut(1059, Value(1))]),
    ("vkGetImageOpaqueCaptureDescriptorDataEXT", &[Object, In(559, One), Word]),
    ("vkGetImageSparseMemoryRequirements", &[Object, Long, Word, Word]),
    ("vkGetImageSparseMemoryRequirements2", &[Object, In(262, One), Word, InOut(264, Through(2))]),
    ("vkGetImageSparseMemoryRequirements2KHR", &[Object, In(262, One), Word, InOut(264, Through(2))]),
    ("vkGetImageSubresourceLayout", &[Object, Long, Word, Word]),
    ("vkGetImageSubresourceLayout2", &[Object, Long, In(617, One), InOut(616, One)]),
    ("vkGetImageSubresourceLayout2EXT", &[Object, Long, In(617, One), InOut(616, One)]),
    ("vkGetImageSubresourceLayout2KHR", &[Object, Long, In(617, One), InOut(616, One)]),
    ("vkGetImageViewAddressNVX", &[Object, Long, InOut(72, One)]),
    ("vkGetImageViewHandle64NVX", &[Object, In(71, One)]),
    ("vkGetImageViewHandleNVX", &[Object, In(71, One)]),
    ("vkGetImageViewOpaqueCaptureDescriptorDataEXT", &[Object, In(560, One), Word]),
    ("vkGetInstanceProcAddr", &[Object, Word]),
    ("vkGetLatencyTimingsLegacyNV", &[Object, Word]),
    ("vkGetLatencyTimingsNV", &[Object, Long, InOut(826, One)]),
    ("vkGetMemoryFdKHR", &[Object, In(138, One), Word]),
    ("vkGetMemoryFdPropertiesKHR", &[Object, Word, Word, InOut(137, One)]),
    ("vkGetMemoryHostPointerPropertiesEXT", &[Object, Word, Word, InOut(339, One)]),
    ("vkGetMemoryRemoteAddressNV", &[Object, In(646, One), Word]),
    ("vkGetMemoryWin32HandleKHR", &[Object, In(135, One), Word]),
    ("vkGetMemoryWin32HandleNV", &[Object, Long, Word, Word]),
    ("vkGetMemoryWin32HandlePropertiesKHR", &[Object, Word, Word, InOut(134, One)]),
    ("vkGetMicromapBuildSizesEXT", &[Object, Word, In(669, One), InOut(677, One)]),
    ("vkGetPartitionedAccelerationStructuresBuildSizesNV", &[Object, In(925, One), InOut(287, One)]),
    ("vkGetPastPresentationTimingEXT", &[Object, In(375, One), InOut(376, One)]),
    ("vkGetPastPresentationTimingGOOGLE", &[Object, Long, Word, Word]),
    ("vkGetPerformanceParameterINTEL", &[Object, Word, InOut(1062, One)]),
    ("vkGetPhysicalDeviceCalibrateableTimeDomainsEXT", &[Object, Word, Word]),
    ("vkGetPhysicalDeviceCalibrateableTimeDomainsKHR", &[Object, Word, Word]),
    ("vkGetPhysicalDeviceCooperativeMatrixFlexibleDimensionsPropertiesNV", &[Object, Word, InOut(965, Through(1))]),
    ("vkGetPhysicalDeviceCooperativeMatrixProperties2EXT", &[Object, In(1019, One), Word, InOut(1020, Through(2))]),
    ("vkGetPhysicalDeviceCooperativeMatrixPropertiesKHR", &[Object, Word, InOut(833, Through(1))]),
    ("vkGetPhysicalDeviceCooperativeMatrixPropertiesNV", &[Object, Word, InOut(431, Through(1))]),
    ("vkGetPhysicalDeviceCooperativeVectorPropertiesNV", &[Object, Word, InOut(811, Through(1))]),
    ("vkGetPhysicalDeviceDescriptorSizeEXT", &[Object, Word]),
    ("vkGetPhysicalDeviceDisplayPlaneProperties2KHR", &[Object, Word, InOut(211, Through(1))]),
    ("vkGetPhysicalDeviceDisplayPlanePropertiesKHR", &[Object, Word, Word]),
    ("vkGetPhysicalDeviceDisplayProperties2KHR", &[Object, Word, InOut(210, Through(1))]),
    ("vkGetPhysicalDeviceDisplayPropertiesKHR", &[Object, Word, InOut(1056, Through(1))]),
    ("vkGetPhysicalDeviceExternalBufferProperties", &[Object, In(126, One), InOut(127, One)]),
    ("vkGetPhysicalDeviceExternalBufferPropertiesKHR", &[Object, In(126, One), InOut(127, One)]),
    ("vkGetPhysicalDeviceExternalFenceProperties", &[Object, In(187, One), InOut(188, One)]),
    ("vkGetPhysicalDeviceExternalFencePropertiesKHR", &[Object, In(187, One), InOut(188, One)]),
    ("vkGetPhysicalDeviceExternalImageFormatPropertiesNV", &[Object, Word, Word, Word, Word, Word, Word, Word]),
    ("vkGetPhysicalDeviceExternalSemaphoreProperties", &[Object, In(140, One), InOut(141, One)]),
    ("vkGetPhysicalDeviceExternalSemaphorePropertiesKHR", &[Object, In(140, One), InOut(141, One)]),
    ("vkGetPhysicalDeviceExternalTensorPropertiesARM", &[Object, In(751, One), InOut(752, One)]),
    ("vkGetPhysicalDeviceFeatures", &[Object, Word]),
    ("vkGetPhysicalDeviceFeatures2", &[Object, InOut(92, One)]),
    ("vkGetPhysicalDeviceFeatures2KHR", &[Object, InOut(92, One)]),
    ("vkGetPhysicalDeviceFormatProperties", &[Object, Word, Word]),
    ("vkGetPhysicalDeviceFormatProperties2", &[Object, Word, InOut(94, One)]),
    ("vkGetPhysicalDeviceFormatProperties2KHR", &[Object, Word, InOut(94, One)]),
    ("vkGetPhysicalDeviceFragmentShadingRatesKHR", &[Object, Word, InOut(403, Through(1))]),
    ("vkGetPhysicalDeviceImageFormatProperties", &[Object, Word, Word, Word, Word, Word, Word]),
    ("vkGetPhysicalDeviceImageFormatProperties2", &[Object, In(96, One), InOut(95, One)]),
    ("vkGetPhysicalDeviceImageFormatProperties2KHR", &[Object, In(96, One), InOut(95, One)]),
    ("vkGetPhysicalDeviceMemoryProperties", &[Object, Word]),
    ("vkGetPhysicalDeviceMemoryProperties2", &[Object, InOut(98, One)]),
    ("vkGetPhysicalDeviceMemoryProperties2KHR", &[Object, InOut(98, One)]),
    ("vkGetPhysicalDeviceMultisamplePropertiesEXT", &[Object, Word, InOut(255, One)]),
    ("vkGetPhysicalDeviceOpticalFlowImageFormatsNV", &[Object, In(766, One), Word, InOut(767, Through(2))]),
    ("vkGetPhysicalDevicePresentRectanglesKHR", &[Object, Long, Word, Word]),
    ("vkGetPhysicalDeviceProperties", &[Object, InOut(1064, One)]),
    ("vkGetPhysicalDeviceProperties2", &[Object, InOut(93, One)]),
    ("vkGetPhysicalDeviceProperties2KHR", &[Object, InOut(93, One)]),
    ("vkGetPhysicalDeviceQueueFamilyDataGraphEngineOperationPropertiesARM", &[Object, Word, In(853, One), InOut(1047, One)]),
    ("vkGetPhysicalDeviceQueueFamilyDataGraphOpticalFlowImageFormatsARM", &[Object, Word, In(853, One), In(1004, One), Word, InOut(1005, Through(4))]),
    ("vkGetPhysicalDeviceQueueFamilyDataGraphProcessingEnginePropertiesARM", &[Object, In(854, One), InOut(852, One)]),
    ("vkGetPhysicalDeviceQueueFamilyDataGraphPropertiesARM", &[Object, Word, Word, InOut(853, Through(2))]),
    ("vkGetPhysicalDeviceQueueFamilyPerformanceQueryPassesKHR", &[Object, In(197, One), Word]),
    ("vkGetPhysicalDeviceQueueFamilyProperties", &[Object, Word, Word]),
    ("vkGetPhysicalDeviceQueueFamilyProperties2", &[Object, Word, InOut(97, Through(1))]),
    ("vkGetPhysicalDeviceQueueFamilyProperties2KHR", &[Object, Word, InOut(97, Through(1))]),
    ("vkGetPhysicalDeviceSparseImageFormatProperties", &[Object, Word, Word, Word, Word, Word, Word, Word]),
    ("vkGetPhysicalDeviceSparseImageFormatProperties2", &[Object, In(100, One), Word, InOut(99, Through(2))]),
    ("vkGetPhysicalDeviceSparseImageFormatProperties2KHR", &[Object, In(100, One), Word, InOut(99, Through(2))]),
    ("vkGetPhysicalDeviceSupportedFramebufferMixedSamplesCombinationsNV", &[Object, Word, InOut(435, Through(1))]),
    ("vkGetPhysicalDeviceSurfaceCapabilities2EXT", &[Object, Long, InOut(158, One)]),
    ("vkGetPhysicalDeviceSurfaceCapabilities2KHR", &[Object, In(206, One), InOut(207, One)]),
    ("vkGetPhysicalDeviceSurfaceCapabilitiesKHR", &[Object, Long, Word]),
    ("vkGetPhysicalDeviceSurfaceFormats2KHR", &[Object, In(206, One), Word, InOut(208, Through(2))]),
    ("vkGetPhysicalDeviceSurfaceFormatsKHR", &[Object, Long, Word, Word]),
    ("vkGetPhysicalDeviceSurfacePresentModes2EXT", &[Object, In(206, One), Word, Word]),
    ("vkGetPhysicalDeviceSurfacePresentModesKHR", &[Object, Long, Word, Word]),
    ("vkGetPhysicalDeviceSurfaceSupportKHR", &[Object, Word, Long, Word]),
    ("vkGetPhysicalDeviceToolProperties", &[Object, Word, InOut(426, Through(1))]),
    ("vkGetPhysicalDeviceToolPropertiesEXT", &[Object, Word, InOut(426, Through(1))]),
    ("vkGetPhysicalDeviceWin32PresentationSupportKHR", &[Object, Word]),
    ("vkGetPipelineBinaryDataKHR", &[Object, In(798, One), InOut(795, One), SizeOut, Word]),
    ("vkGetPipelineCacheData", &[Object, Long, SizeOut, Word]),
    ("vkGetPipelineExecutableInternalRepresentationsKHR", &[Object, In(460, One), Word, InOut(462, Through(2))]),
    ("vkGetPipelineExecutablePropertiesKHR", &[Object, In(458, One), Word, InOut(459, Through(2))]),
    ("vkGetPipelineExecutableStatisticsKHR", &[Object, In(460, One), Word, InOut(461, Through(2))]),
    ("vkGetPipelineIndirectDeviceAddressNV", &[Object, In(717, One)]),
    ("vkGetPipelineIndirectMemoryRequirementsNV", &[Object, In(28, One), InOut(263, One)]),
    ("vkGetPipelineKeyKHR", &[Object, In(799, One), InOut(795, One)]),
    ("vkGetPipelinePropertiesEXT", &[Object, In(458, One), InOut(1047, One)]),
    ("vkGetPrivateData", &[Object, Word, Long, Long, Word]),
    ("vkGetPrivateDataEXT", &[Object, Word, Long, Long, Word]),
    ("vkGetQueryPoolResults", &[Object, Long, Word, Word, Word, Word, Long, Word]),
    ("vkGetQueueCheckpointData2NV", &[Object, Word, InOut(552, Through(1))]),
    ("vkGetQueueCheckpointDataNV", &[Object, Word, InOut(362, Through(1))]),
    ("vkGetRayTracingCaptureReplayShaderGroupHandlesKHR", &[Object, Long, Word, Word, Word, Word]),
    ("vkGetRayTracingShaderGroupHandlesKHR", &[Object, Long, Word, Word, Word, Word]),
    ("vkGetRayTracingShaderGroupHandlesNV", &[Object, Long, Word, Word, Word, Word]),
    ("vkGetRayTracingShaderGroupStackSizeKHR", &[Object, Long, Word, Word]),
    ("vkGetRefreshCycleDurationGOOGLE", &[Object, Long, Word]),
    ("vkGetRenderAreaGranularity", &[Object, Long, Word]),
    ("vkGetRenderingAreaGranularity", &[Object, In(775, One), Word]),
    ("vkGetRenderingAreaGranularityKHR", &[Object, In(775, One), Word]),
    ("vkGetSamplerOpaqueCaptureDescriptorDataEXT", &[Object, In(561, One), Word]),
    ("vkGetSemaphoreCounterValue", &[Object, Long, Word]),
    ("vkGetSemaphoreCounterValueKHR", &[Object, Long, Word]),
    ("vkGetSemaphoreFdKHR", &[Object, In(148, One), Word]),
    ("vkGetSemaphoreWin32HandleKHR", &[Object, In(146, One), Word]),
    ("vkGetShaderBinaryDataEXT", &[Object, Long, SizeOut, Word]),
    ("vkGetShaderInfoAMD", &[Object, Long, Word, Word, SizeOut, Word]),
    ("vkGetShaderInstrumentationValuesARM", &[Object, Long, Word, Word, Word]),
    ("vkGetShaderModuleCreateInfoIdentifierEXT", &[Object, In(15, One), InOut(763, One)]),
    ("vkGetShaderModuleIdentifierEXT", &[Object, Long, InOut(763, One)]),
    ("vkGetSleepStatusLegacyNV", &[Object, Word]),
    ("vkGetSwapchainCounterEXT", &[Object, Long, Word, Word]),
    ("vkGetSwapchainImagesKHR", &[Object, Long, Word, Word]),
    ("vkGetSwapchainStatusKHR", &[Object, Long]),
    ("vkGetSwapchainTimeDomainPropertiesEXT", &[Object, Long, InOut(372, One), Word]),
    ("vkGetSwapchainTimingPropertiesEXT", &[Object, Long, InOut(371, One), Word]),
    ("vkGetTensorMemoryRequirementsARM", &[Object, In(743, One), InOut(263, One)]),
    ("vkGetTensorOpaqueCaptureDataARM", &[Object, Word, Word, InOut(1059, Value(1))]),
    ("vkGetTensorOpaqueCaptureDescriptorDataARM", &[Object, In(757, One), Word]),
    ("vkGetTensorViewOpaqueCaptureDescriptorDataARM", &[Object, In(758, One), Word]),
    ("vkGetValidationCacheDataEXT", &[Object, Long, SizeOut, Word]),
    ("vkGetWinrtDisplayNV", &[Object, Word, Word]),
    ("vkImportFenceFdKHR", &[Object, In(193, One)]),
    ("vkImportFenceWin32HandleKHR", &[Object, In(190, One)]),
    ("vkImportSemaphoreFdKHR", &[Object, In(147, One)]),
    ("vkImportSemaphoreWin32HandleKHR", &[Object, In(143, One)]),
    ("vkInitializePerformanceApiINTEL", &[Object, In(382, One)]),
    ("vkInvalidateMappedMemoryRanges", &[Object, Word, In(5, Value(1))]),
    ("vkLatencySleepLegacyNV", &[Object, Long, Long]),
    ("vkLatencySleepNV", &[Object, Long, In(824, One)]),
    ("vkMergePipelineCaches", &[Object, Long, Word, Word]),
    ("vkMergeValidationCachesEXT", &[Object, Long, Word, Word]),
    ("vkQueueBeginDebugUtilsLabelEXT", &[Object, In(219, One)]),
    ("vkQueueBindSparse", &[Object, Word, In(6, Value(1)), Long]),
    ("vkQueueEndDebugUtilsLabelEXT", &[Object]),
    ("vkQueueInsertDebugUtilsLabelEXT", &[Object, In(219, One)]),
    ("vkQueueNotifyOutOfBandLegacyNV", &[Object, Word]),
    ("vkQueueNotifyOutOfBandNV", &[Object, In(829, One)]),
    ("vkQueuePresentKHR", &[Object, In(55, One)]),
    ("vkQueueSetPerfHintQCOM", &[Object, In(528, One)]),
    ("vkQueueSetPerformanceConfigurationINTEL", &[Object, Long]),
    ("vkQueueSubmit", &[Object, Word, In(3, Value(1)), Long]),
    ("vkQueueSubmit2", &[Object, Word, In(547, Value(1)), Long]),
    ("vkQueueSubmit2KHR", &[Object, Word, In(547, Value(1)), Long]),
    ("vkQueueWaitIdle", &[Object]),
    ("vkRegisterCustomBorderColorEXT", &[Object, In(512, One), Word, Word]),
    ("vkRegisterDeviceEventEXT", &[Object, In(160, One), Word, Word]),
    ("vkRegisterDisplayEventEXT", &[Object, Long, In(161, One), Word, Word]),
    ("vkReleaseCapturedPipelineDataKHR", &[Object, In(797, One), Word]),
    ("vkReleaseDisplayEXT", &[Object, Long]),
    ("vkReleaseFullScreenExclusiveModeEXT", &[Object, Long]),
    ("vkReleasePerformanceConfigurationINTEL", &[Object, Long]),
    ("vkReleaseProfilingLockKHR", &[Object]),
    ("vkReleaseSwapchainImagesEXT", &[Object, In(487, One)]),
    ("vkReleaseSwapchainImagesKHR", &[Object, In(487, One)]),
    ("vkResetCommandBuffer", &[Object, Word]),
    ("vkResetCommandPool", &[Object, Long, Word]),
    ("vkResetDescriptorPool", &[Object, Long, Word]),
    ("vkResetEvent", &[Object, Long]),
    ("vkResetFences", &[Object, Word, Word]),
    ("vkResetGpaSessionAMD", &[Object, Long]),
    ("vkResetQueryPool", &[Object, Long, Word, Word]),
    ("vkResetQueryPoolEXT", &[Object, Long, Word, Word]),
    ("vkSetDebugUtilsObjectNameEXT", &[Object, In(217, One)]),
    ("vkSetDebugUtilsObjectTagEXT", &[Object, In(218, One)]),
    ("vkSetDeviceMemoryPriorityEXT", &[Object, Long, Word]),
    ("vkSetEvent", &[Object, Long]),
    ("vkSetGpaDeviceClockModeAMD", &[Object, InOut(228, One)]),
    ("vkSetHdrMetadataEXT", &[Object, Word, Word, In(173, Value(1))]),
    ("vkSetLatencyMarkerLegacyNV", &[Object, Long, Word]),
    ("vkSetLatencyMarkerNV", &[Object, Long, In(825, One)]),
    ("vkSetLatencySleepModeLegacyNV", &[Object, Word, Word, Word]),
    ("vkSetLatencySleepModeNV", &[Object, Long, In(823, One)]),
    ("vkSetLocalDimmingAMD", &[Object, Long, Word]),
    ("vkSetPrivateData", &[Object, Word, Long, Long, Long]),
    ("vkSetPrivateDataEXT", &[Object, Word, Long, Long, Long]),
    ("vkSetSwapchainPresentTimingQueueSizeEXT", &[Object, Long, Word]),
    ("vkShutdownLatencyDeviceLegacyNV", &[Object]),
    ("vkSignalSemaphore", &[Object, In(369, One)]),
    ("vkSignalSemaphoreKHR", &[Object, In(369, One)]),
    ("vkSubmitDebugUtilsMessageEXT", &[Object, Word, Word, In(220, One)]),
    ("vkTransitionImageLayout", &[Object, Word, In(469, Value(1))]),
    ("vkTransitionImageLayoutEXT", &[Object, Word, In(469, Value(1))]),
    ("vkTrimCommandPool", &[Object, Long, Word]),
    ("vkTrimCommandPoolKHR", &[Object, Long, Word]),
    ("vkUninitializePerformanceApiINTEL", &[Object]),
    ("vkUnmapMemory", &[Object, Long]),
    ("vkUnmapMemory2", &[Object, In(474, One)]),
    ("vkUnmapMemory2KHR", &[Object, In(474, One)]),
    ("vkUnregisterCustomBorderColorEXT", &[Object, Word]),
    ("vkUpdateDescriptorSetWithTemplate", &[Object, Long, Long, Word]),
    ("vkUpdateDescriptorSetWithTemplateKHR", &[Object, Long, Long, Word]),
    ("vkUpdateDescriptorSets", &[Object, Word, In(34, Value(1)), Word, In(35, Value(3))]),
    ("vkUpdateIndirectExecutionSetPipelineEXT", &[Object, Long, Word, In(935, Value(2))]),
    ("vkUpdateIndirectExecutionSetShaderEXT", &[Object, Long, Word, In(936, Value(2))]),
    ("vkWaitForFences", &[Object, Word, Word, Word, Long]),
    ("vkWaitForPresent2KHR", &[Object, Long, In(787, One)]),
    ("vkWaitForPresentKHR", &[Object, Long, Long, Long]),
    ("vkWaitSemaphores", &[Object, In(368, One), Long]),
    ("vkWaitSemaphoresKHR", &[Object, In(368, One), Long]),
    ("vkWriteAccelerationStructuresPropertiesKHR", &[Object, Word, Word, Word, Word, Word, Word]),
    ("vkWriteMicromapsPropertiesEXT", &[Object, Word, Word, Word, Word, Word, Word]),
    ("vkWriteResourceDescriptorsEXT", &[Object, Word, In(233, Value(1)), In(1059, Value(1))]),
    ("vkWriteSamplerDescriptorsEXT", &[Object, Word, In(30, Value(1)), In(1059, Value(1))]),
];
}
