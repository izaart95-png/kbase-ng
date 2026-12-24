// SPDX-License-Identifier: GPL-2.0
/*
 * kbase_ng_stub.c - Phase 2 Kbase-NG driver-handover stub.
 * Target: Linux 6.1.145-android14-11 aarch64 (GKI), clang 17, Mali-G615 MC2.
 *
 * Binds the Mali platform device after stock mali_kbase_mt6878_r44 is unbound,
 * powers the GPU through the same MTK vendor exports stock kbase uses, reads
 * GPU_ID/SHADER_PRESENT/feature registers, prints the stock-format gpuinfo line,
 * powers the GPU back down if we took a power reference, and unmaps everything.
 * No IRQ handlers, no exports, no register writes, no DMA.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/platform_device.h>
#include <linux/of.h>
#include <linux/io.h>
#include <linux/ioport.h>

/* MTK vendor exports (owners: mtk_gpufreq_wrapper, mtk_gpu_hal, ged). */
extern unsigned int gpufreq_bringup(void);
extern unsigned int gpufreq_power_ctrl_enable(void);
extern int gpufreq_power_control(int power_state);
extern unsigned int gpufreq_get_shader_present(void);
extern unsigned int gpufreq_get_cur_freq(int target);
extern unsigned int gpufreq_get_cur_volt(int target);
extern int gpufreq_get_cur_oppidx(int target);
extern void mtk_notify_gpu_power_change(int power_state);
extern void ged_dvfs_gpu_clock_switch_notify(unsigned int state);

enum {
	STUB_TARGET_DEFAULT = 0,
	STUB_POWER_OFF = 0,
	STUB_POWER_ON = 1,
	STUB_GED_POWER_OFF = 0,
	STUB_GED_POWER_ON = 2,
};

#define STUB_GPU_ID_OFF		0x000
#define STUB_L2_FEATURES_OFF	0x004
#define STUB_GPU_FEATURES_LO_OFF 0x060
#define STUB_GPU_FEATURES_HI_OFF 0x064
#define STUB_SHADER_PRESENT_LO_OFF 0x100
#define STUB_SHADER_PRESENT_HI_OFF 0x104
#define STUB_COHERENCY_FEATURES_OFF 0x300

static const char *stub_gpu_name(u32 product_id)
{
	/* Stock mask GPU_ID2_PRODUCT_MODEL >> 16 = 0xF00F; LTUX = 0xB003. */
	if ((product_id & 0xF00FU) == 0xB003U)
		return "Mali-G615";
	return "Mali-unknown";
}

static int stub_irq_byname(struct platform_device *pdev,
			   const char *upper, const char *lower)
{
	int irq = platform_get_irq_byname(pdev, upper);

	if (irq < 0)
		irq = platform_get_irq_byname(pdev, lower);
	return irq;
}

static int stub_probe(struct platform_device *pdev)
{
	struct resource *res;
	void __iomem *base;
	unsigned int bringup, enable, vendor_shader, freq_khz, volt_raw;
	int oppidx, irq_job, irq_mmu, irq_gpu, irq_event, irq_pwr;
	int ret, owned = 0;
	u32 gpu_id, shader_lo, shader_hi, l2_features;
	u32 gpu_feat_lo, gpu_feat_hi, coherency;
	u32 product_id, major, minor, status, x, cores;
	u64 shader_present;
	const char *name;

	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res) {
		pr_err("kbase-ng stub: no MEM resource on %s\n",
		       dev_name(&pdev->dev));
		return -ENODEV;
	}

	base = ioremap(res->start, resource_size(res));
	if (!base) {
		pr_err("kbase-ng stub: ioremap %llx+%llx failed\n",
		       (unsigned long long)res->start,
		       (unsigned long long)resource_size(res));
		return -ENOMEM;
	}

	irq_job = stub_irq_byname(pdev, "JOB", "job");
	irq_mmu = stub_irq_byname(pdev, "MMU", "mmu");
	irq_gpu = stub_irq_byname(pdev, "GPU", "gpu");
	irq_event = stub_irq_byname(pdev, "EVENT", "event");
	irq_pwr = stub_irq_byname(pdev, "PWR", "pwr");

	pr_info("kbase-ng stub: probe dev=%s mem=%llx+%llx irqs JOB=%d MMU=%d GPU=%d EVENT=%d PWR=%d\n",
		dev_name(&pdev->dev),
		(unsigned long long)res->start,
		(unsigned long long)resource_size(res),
		irq_job, irq_mmu, irq_gpu, irq_event, irq_pwr);

	bringup = gpufreq_bringup();
	enable = gpufreq_power_ctrl_enable();
	vendor_shader = gpufreq_get_shader_present();
	freq_khz = gpufreq_get_cur_freq(STUB_TARGET_DEFAULT);
	volt_raw = gpufreq_get_cur_volt(STUB_TARGET_DEFAULT);
	oppidx = gpufreq_get_cur_oppidx(STUB_TARGET_DEFAULT);
	pr_info("kbase-ng stub: vendor preflight bringup=%u power_ctrl_enable=%u shader_field=0x%x cur_freq_khz=%u cur_volt_raw=%u cur_oppidx=%d\n",
		bringup, enable, vendor_shader, freq_khz, volt_raw, oppidx);

	if (bringup) {
		pr_info("kbase-ng stub: bringup mode; GPU presumed powered, skip power_control\n");
	} else if (!enable) {
		pr_info("kbase-ng stub: power control disabled; GPU always-on, skip power_control\n");
	} else {
		ret = gpufreq_power_control(STUB_POWER_ON);
		if (ret < 0) {
			pr_err("kbase-ng stub: gpufreq_power_control(ON) failed ret=%d\n",
			       ret);
			iounmap(base);
			return -EIO;
		}
		owned = 1;
		pr_info("kbase-ng stub: gpufreq_power_control(ON) ret=%d\n", ret);
		ged_dvfs_gpu_clock_switch_notify(STUB_GED_POWER_ON);
		mtk_notify_gpu_power_change(1);
	}

	gpu_id = readl(base + STUB_GPU_ID_OFF);
	shader_lo = readl(base + STUB_SHADER_PRESENT_LO_OFF);
	shader_hi = readl(base + STUB_SHADER_PRESENT_HI_OFF);
	l2_features = readl(base + STUB_L2_FEATURES_OFF);
	gpu_feat_lo = readl(base + STUB_GPU_FEATURES_LO_OFF);
	gpu_feat_hi = readl(base + STUB_GPU_FEATURES_HI_OFF);
	coherency = readl(base + STUB_COHERENCY_FEATURES_OFF);

	shader_present = ((u64)shader_hi << 32) | shader_lo;
	cores = 0;
	for (x = shader_lo; x; x >>= 1)
		cores += x & 1U;
	for (x = shader_hi; x; x >>= 1)
		cores += x & 1U;

	product_id = (gpu_id >> 16) & 0xFFFFU;
	major = (gpu_id >> 12) & 0xFU;
	minor = (gpu_id >> 4) & 0xFFU;
	status = gpu_id & 0xFU;
	name = stub_gpu_name(product_id);

	pr_info("kbase-ng stub: gpuinfo: %s %u cores r%up%u 0x%04X\n",
		name, cores, major, minor, product_id);
	pr_info("kbase-ng stub: raw GPU_ID=0x%08x status=%u shader_present=0x%016llx lo=0x%08x hi=0x%08x L2_FEATURES=0x%08x GPU_FEATURES=0x%08x%08x COHERENCY=0x%08x\n",
		gpu_id, status, shader_present, shader_lo, shader_hi,
		l2_features, gpu_feat_hi, gpu_feat_lo, coherency);

	if (owned) {
		mtk_notify_gpu_power_change(0);
		ged_dvfs_gpu_clock_switch_notify(STUB_GED_POWER_OFF);
		ret = gpufreq_power_control(STUB_POWER_OFF);
		pr_info("kbase-ng stub: gpufreq_power_control(OFF) ret=%d\n", ret);
		if (ret < 0)
			pr_err("kbase-ng stub: power OFF failed ret=%d\n", ret);
	}

	iounmap(base);
	pr_info("kbase-ng stub: probe complete\n");
	return 0;
}

static int stub_remove(struct platform_device *pdev)
{
	pr_info("kbase-ng stub: remove %s\n", dev_name(&pdev->dev));
	return 0;
}

static const struct of_device_id kbase_ng_stub_of_match[] = {
	{ .compatible = "arm,mali-valhall" },
	{ }
};

static struct platform_driver kbase_ng_stub_driver = {
	.probe = stub_probe,
	.remove = stub_remove,
	.driver = {
		.name = "kbase_ng_stub",
		.of_match_table = kbase_ng_stub_of_match,
	},
};

static int __init stub_init(void)
{
	int ret = platform_driver_register(&kbase_ng_stub_driver);

	pr_info("kbase-ng stub: platform_driver_register rc=%d\n", ret);
	return ret;
}

static void __exit stub_exit(void)
{
	platform_driver_unregister(&kbase_ng_stub_driver);
	pr_info("kbase-ng stub: unloaded\n");
}

module_init(stub_init);
module_exit(stub_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Kbase-NG phase2 driver-handover stub (platform bind, GPU ID read)");
MODULE_AUTHOR("Kbase-NG");
