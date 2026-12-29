// SPDX-License-Identifier: GPL-2.0
/*
 * kbase_ng.c - Phase 3 M3.1 Kbase-NG host-safe Mali platform driver.
 * Target: Linux 6.1.145-android14-11 aarch64 (GKI), clang 17, MT6878 Mali-G615 MC2.
 *
 * Binds the Mali platform device when the stock driver is unbound, records IRQ
 * virqs without requesting them, powers the GPU through the MTK substrate
 * wrapper subset (Stage-C-proven synchronous probe path), reads the
 * configuration registers once, builds the stock 723-byte GPU property buffer
 * plus the gpuinfo sysfs attribute, registers its own mali%d misc device, and
 * implements the r44p1 query ioctl subset.
 *
 * Probe hardens the host-safe path with kmsg breadcrumbs around every stage
 * and vendor call, runs synchronously in the caller context
 * (PROBE_FORCE_SYNCHRONOUS), and derives gpu_freq_khz_max from the shared
 * working OPP table (pure read) instead of the gpufreq_get_freq_by_idx IPI.
 *
 * No register writes, no IRQ handlers, no MMIO mapping beyond the config
 * window, no DMA, no firmware load.  Cached properties need no continuous
 * power; the GPU is powered down at the end of probe when a power reference
 * was taken.
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/platform_device.h>
#include <linux/of.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/fcntl.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/timekeeping.h>
#include <linux/time64.h>
#include <linux/mm.h>
#include <linux/device.h>
#include <linux/sysfs.h>
#include <linux/atomic.h>
#include <linux/ioctl.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/compiler.h>
#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/kthread.h>
#include <linux/delay.h>
#include <linux/err.h>

/* MTK vendor exports (owners: mtk_gpufreq_wrapper, mtk_gpu_hal, ged). */
extern unsigned int gpufreq_bringup(void);
extern unsigned int gpufreq_power_ctrl_enable(void);
extern int gpufreq_power_control(int power_state);
extern unsigned int gpufreq_get_shader_present(void);
extern const u32 *gpufreq_get_working_table(unsigned int target);
extern void mtk_notify_gpu_power_change(int power_state);
extern void ged_dvfs_gpu_clock_switch_notify(unsigned int state);

enum {
	NG_TARGET_DEFAULT = 0,
	NG_GPU_PWR_OFF = 0,
	NG_GPU_PWR_ON = 1,
	NG_GED_POWER_OFF = 0,
	NG_GED_POWER_ON = 2,
};

#define NG_REG_GPU_ID			0x000
#define NG_REG_L2_FEATURES		0x004
#define NG_REG_CORE_FEATURES		0x008
#define NG_REG_TILER_FEATURES		0x00C
#define NG_REG_MEM_FEATURES		0x010
#define NG_REG_MMUF			0x014
#define NG_REG_AS_PRESENT		0x018
#define NG_REG_GPU_FEATURES_LO		0x060
#define NG_REG_GPU_FEATURES_HI		0x064
#define NG_REG_CYCLE_COUNT_LO		0x090
#define NG_REG_CYCLE_COUNT_HI		0x094
#define NG_REG_TIMESTAMP_LO		0x098
#define NG_REG_TIMESTAMP_HI		0x09C
#define NG_REG_THREAD_MAX_THREADS	0x0A0
#define NG_REG_THREAD_MAX_WORKGROUP_SIZE 0x0A4
#define NG_REG_THREAD_MAX_BARRIER_SIZE	0x0A8
#define NG_REG_THREAD_FEATURES		0x0AC
#define NG_REG_TEXTURE_FEATURES(n)	(0x0B0U + ((unsigned int)(n) << 2))
#define NG_REG_SHADER_PRESENT_LO	0x100
#define NG_REG_SHADER_PRESENT_HI	0x104
#define NG_REG_TILER_PRESENT_LO		0x110
#define NG_REG_TILER_PRESENT_HI		0x114
#define NG_REG_L2_PRESENT_LO		0x120
#define NG_REG_L2_PRESENT_HI		0x124
#define NG_REG_COHERENCY_FEATURES	0x300
#define NG_REG_THREAD_TLS_ALLOC		0x310
#define NG_REG_STACK_PRESENT_LO		0xE00
#define NG_REG_STACK_PRESENT_HI		0xE04

#define NG_GPU_ID_PRODUCT_SHIFT		16
#define NG_GPU_ID_MODEL_MASK		0xF00FU
#define NG_GPU_ID_MAJOR_MASK		0xF000U
#define NG_GPU_ID_MAJOR_SHIFT		12
#define NG_GPU_ID_MINOR_MASK		0x0FF0U
#define NG_GPU_ID_MINOR_SHIFT		4
#define NG_GPU_FEATURES_MIN_GPU_ID	0xB8520000U
#define NG_COHERENCY_NONE		0x1fU

#define NG_MAX_JOB_SLOTS		16
#define NG_NUM_TEXTURE_FEATURES		4
#define NG_MAX_COHERENT_GROUPS		16

#define NG_THREAD_MT_DEFAULT		256
#define NG_THREAD_MWS_DEFAULT		256
#define NG_THREAD_MBS_DEFAULT		256
#define NG_THREAD_MR_DEFAULT		1024
#define NG_THREAD_MTQ_DEFAULT		4
#define NG_THREAD_MTGS_DEFAULT		10
#define NG_PC_SIZE_LOG2			24
#define NG_GPU_FREQ_KHZ_MAX_DEFAULT	5000

#define NG_BASE_UK_VERSION_MAJOR	1
#define NG_BASE_UK_VERSION_MINOR	21
#define NG_CONTEXT_CREATE_KERNEL_FLAGS	0x7AU
#define NG_CONTEXT_SYSTEM_MONITOR_DISABLED 0x2U
#define NG_API_VERSION(major, minor) \
	((((unsigned long)(major) & 0xFFFUL) << 20) | \
	 (((unsigned long)(minor) & 0xFFFUL) << 8))

#define NG_PROP_BUFFER_SIZE		723
#define NG_MIN_REG_WINDOW		0x0E08U

/* Base UK ioctl commands (r44p1 UAPI, KBASE_IOCTL_TYPE = 0x80). */
#define NG_IOCTL_TYPE			0x80

struct ng_ioctl_version_check {
	u16 major;
	u16 minor;
};

struct ng_ioctl_set_flags {
	u32 create_flags;
};

struct ng_ioctl_get_gpuprops {
	u64 buffer;
	u32 size;
	u32 flags;
};

struct ng_ioctl_disjoint_query {
	u32 counter;
};

struct ng_ioctl_get_ddk_version {
	u64 version_buffer;
	u32 size;
	u32 padding;
};

union ng_ioctl_timeinfo {
	struct {
		u32 request_flags;
		u32 paddings[7];
	} in;
	struct {
		u64 sec;
		u32 nsec;
		u32 padding;
		u64 timestamp;
		u64 cycle_counter;
	} out;
};

struct ng_ioctl_context_priority_check {
	u8 priority;
};

#define NG_IOCTL_VERSION_CHECK_RESERVED \
	_IOWR(NG_IOCTL_TYPE, 0, struct ng_ioctl_version_check)
#define NG_IOCTL_VERSION_CHECK \
	_IOWR(NG_IOCTL_TYPE, 52, struct ng_ioctl_version_check)
#define NG_IOCTL_SET_FLAGS \
	_IOW(NG_IOCTL_TYPE, 1, struct ng_ioctl_set_flags)
#define NG_IOCTL_GET_GPUPROPS \
	_IOW(NG_IOCTL_TYPE, 3, struct ng_ioctl_get_gpuprops)
#define NG_IOCTL_DISJOINT_QUERY \
	_IOR(NG_IOCTL_TYPE, 12, struct ng_ioctl_disjoint_query)
#define NG_IOCTL_GET_DDK_VERSION \
	_IOW(NG_IOCTL_TYPE, 13, struct ng_ioctl_get_ddk_version)
#define NG_IOCTL_GET_CPU_GPU_TIMEINFO \
	_IOWR(NG_IOCTL_TYPE, 50, union ng_ioctl_timeinfo)
#define NG_IOCTL_CONTEXT_PRIORITY_CHECK \
	_IOWR(NG_IOCTL_TYPE, 54, struct ng_ioctl_context_priority_check)

/* Local mirrors of the r44p1 UAPI property structs (exact layout). */
struct ng_core_props {
	u32 product_id;
	u16 version_status;
	u16 minor_revision;
	u16 major_revision;
	u16 padding;
	u32 gpu_freq_khz_max;
	u32 log2_program_counter_size;
	u32 texture_features[NG_NUM_TEXTURE_FEATURES];
	u8 paddings[4];
	u64 gpu_available_memory_size;
};

struct ng_l2_props {
	u8 log2_line_size;
	u8 log2_cache_size;
	u8 num_l2_slices;
	u8 padding[5];
};

struct ng_tiler_props {
	u32 bin_size_bytes;
	u32 max_active_levels;
};

struct ng_thread_props {
	u32 max_threads;
	u32 max_workgroup_size;
	u32 max_barrier_size;
	u16 max_registers;
	u8 max_task_queue;
	u8 max_thread_group_split;
	u8 impl_tech;
	u8 padding[3];
	u32 tls_alloc;
};

struct ng_raw_props {
	u64 shader_present;
	u64 tiler_present;
	u64 l2_present;
	u64 stack_present;
	u32 l2_features;
	u32 core_features;
	u32 mem_features;
	u32 mmufeat;
	u32 as_present;
	u32 js_present;
	u32 js_features[NG_MAX_JOB_SLOTS];
	u32 tiler_features;
	u32 texture_features[NG_NUM_TEXTURE_FEATURES];
	u32 gpu_id;
	u32 thread_max_threads;
	u32 thread_max_workgroup_size;
	u32 thread_max_barrier_size;
	u32 thread_features;
	u32 coherency_mode;
	u32 thread_tls_alloc;
	u64 gpu_features;
};

struct ng_coherent_group {
	u64 core_mask;
	u16 num_cores;
	u16 padding[3];
};

struct ng_coherent_info {
	u32 num_groups;
	u32 num_core_groups;
	u32 coherency;
	u32 padding;
	struct ng_coherent_group group[NG_MAX_COHERENT_GROUPS];
};

struct ng_base_gpu_props {
	struct ng_core_props core_props;
	struct ng_l2_props l2_props;
	u64 unused_1;
	struct ng_tiler_props tiler_props;
	struct ng_thread_props thread_props;
	struct ng_raw_props raw_props;
	struct ng_coherent_info coherency_info;
};

/* GPU property IDs (r44p1 UAPI). */
#define NG_GPUPROP_PRODUCT_ID			1
#define NG_GPUPROP_VERSION_STATUS		2
#define NG_GPUPROP_MINOR_REVISION		3
#define NG_GPUPROP_MAJOR_REVISION		4
#define NG_GPUPROP_GPU_FREQ_KHZ_MAX		6
#define NG_GPUPROP_LOG2_PROGRAM_COUNTER_SIZE	8
#define NG_GPUPROP_TEXTURE_FEATURES_0		9
#define NG_GPUPROP_TEXTURE_FEATURES_1		10
#define NG_GPUPROP_TEXTURE_FEATURES_2		11
#define NG_GPUPROP_GPU_AVAILABLE_MEMORY_SIZE	12
#define NG_GPUPROP_L2_LOG2_LINE_SIZE		13
#define NG_GPUPROP_L2_LOG2_CACHE_SIZE		14
#define NG_GPUPROP_L2_NUM_L2_SLICES		15
#define NG_GPUPROP_TILER_BIN_SIZE_BYTES		16
#define NG_GPUPROP_TILER_MAX_ACTIVE_LEVELS	17
#define NG_GPUPROP_MAX_THREADS			18
#define NG_GPUPROP_MAX_WORKGROUP_SIZE		19
#define NG_GPUPROP_MAX_BARRIER_SIZE		20
#define NG_GPUPROP_MAX_REGISTERS		21
#define NG_GPUPROP_MAX_TASK_QUEUE		22
#define NG_GPUPROP_MAX_THREAD_GROUP_SPLIT	23
#define NG_GPUPROP_IMPL_TECH			24
#define NG_GPUPROP_RAW_SHADER_PRESENT		25
#define NG_GPUPROP_RAW_TILER_PRESENT		26
#define NG_GPUPROP_RAW_L2_PRESENT		27
#define NG_GPUPROP_RAW_STACK_PRESENT		28
#define NG_GPUPROP_RAW_L2_FEATURES		29
#define NG_GPUPROP_RAW_CORE_FEATURES		30
#define NG_GPUPROP_RAW_MEM_FEATURES		31
#define NG_GPUPROP_RAW_MMUF			32
#define NG_GPUPROP_RAW_AS_PRESENT		33
#define NG_GPUPROP_RAW_JS_PRESENT		34
#define NG_GPUPROP_RAW_JS_FEATURES_0		35
#define NG_GPUPROP_RAW_JS_FEATURES_1		36
#define NG_GPUPROP_RAW_JS_FEATURES_2		37
#define NG_GPUPROP_RAW_JS_FEATURES_3		38
#define NG_GPUPROP_RAW_JS_FEATURES_4		39
#define NG_GPUPROP_RAW_JS_FEATURES_5		40
#define NG_GPUPROP_RAW_JS_FEATURES_6		41
#define NG_GPUPROP_RAW_JS_FEATURES_7		42
#define NG_GPUPROP_RAW_JS_FEATURES_8		43
#define NG_GPUPROP_RAW_JS_FEATURES_9		44
#define NG_GPUPROP_RAW_JS_FEATURES_10		45
#define NG_GPUPROP_RAW_JS_FEATURES_11		46
#define NG_GPUPROP_RAW_JS_FEATURES_12		47
#define NG_GPUPROP_RAW_JS_FEATURES_13		48
#define NG_GPUPROP_RAW_JS_FEATURES_14		49
#define NG_GPUPROP_RAW_JS_FEATURES_15		50
#define NG_GPUPROP_RAW_TILER_FEATURES		51
#define NG_GPUPROP_RAW_TEXTURE_FEATURES_0	52
#define NG_GPUPROP_RAW_TEXTURE_FEATURES_1	53
#define NG_GPUPROP_RAW_TEXTURE_FEATURES_2	54
#define NG_GPUPROP_RAW_GPU_ID			55
#define NG_GPUPROP_RAW_THREAD_MAX_THREADS	56
#define NG_GPUPROP_RAW_THREAD_MAX_WORKGROUP_SIZE 57
#define NG_GPUPROP_RAW_THREAD_MAX_BARRIER_SIZE	58
#define NG_GPUPROP_RAW_THREAD_FEATURES		59
#define NG_GPUPROP_RAW_COHERENCY_MODE		60
#define NG_GPUPROP_COHERENCY_NUM_GROUPS		61
#define NG_GPUPROP_COHERENCY_NUM_CORE_GROUPS	62
#define NG_GPUPROP_COHERENCY_COHERENCY		63
#define NG_GPUPROP_COHERENCY_GROUP_0		64
#define NG_GPUPROP_COHERENCY_GROUP_1		65
#define NG_GPUPROP_COHERENCY_GROUP_2		66
#define NG_GPUPROP_COHERENCY_GROUP_3		67
#define NG_GPUPROP_COHERENCY_GROUP_4		68
#define NG_GPUPROP_COHERENCY_GROUP_5		69
#define NG_GPUPROP_COHERENCY_GROUP_6		70
#define NG_GPUPROP_COHERENCY_GROUP_7		71
#define NG_GPUPROP_COHERENCY_GROUP_8		72
#define NG_GPUPROP_COHERENCY_GROUP_9		73
#define NG_GPUPROP_COHERENCY_GROUP_10		74
#define NG_GPUPROP_COHERENCY_GROUP_11		75
#define NG_GPUPROP_COHERENCY_GROUP_12		76
#define NG_GPUPROP_COHERENCY_GROUP_13		77
#define NG_GPUPROP_COHERENCY_GROUP_14		78
#define NG_GPUPROP_COHERENCY_GROUP_15		79
#define NG_GPUPROP_TEXTURE_FEATURES_3		80
#define NG_GPUPROP_RAW_TEXTURE_FEATURES_3	81
#define NG_GPUPROP_NUM_EXEC_ENGINES		82
#define NG_GPUPROP_RAW_THREAD_TLS_ALLOC		83
#define NG_GPUPROP_TLS_ALLOC			84
#define NG_GPUPROP_RAW_GPU_FEATURES		85

enum {
	NG_FILE_NEED_VSN = 0,
	NG_FILE_VSN_IN_PROGRESS,
	NG_FILE_NEED_CTX,
	NG_FILE_CTX_IN_PROGRESS,
	NG_FILE_COMPLETE,
};

struct kbase_ng_device {
	struct device *dev;
	void __iomem *base;
	int irq_job;
	int irq_mmu;
	int irq_gpu;
	int irq_event;
	int irq_pwr;
	unsigned int bringup;
	unsigned int power_enable;
	bool owned;
	bool powered;
	bool removed;
	bool misc_registered;
	bool teardown_done;
	u32 gpu_id;
	u32 num_cores;
	struct ng_base_gpu_props props;
	u8 prop_buffer[NG_PROP_BUFFER_SIZE];
	u32 prop_buffer_size;
	struct mutex pm_lock;
	struct miscdevice mdev;
	char mdev_name[16];
	struct list_head entry;
	int refcnt;
};

struct kbase_ng_file {
	struct kbase_ng_device *ngd;
	struct file *filp;
	void *kctx;
	unsigned long api_version;
	atomic_t setup_state;
};

static LIST_HEAD(kbase_ng_dev_list);
static DEFINE_MUTEX(kbase_ng_dev_lock);
static int kbase_ng_dev_nr;

/*
 * Crash-survivable probe breadcrumbs.  console-ramoops is only a small ring;
 * a probe hang outlives it because the charger/thermal messages overwrite the
 * original probe lines.  A helper kthread therefore reprints the current
 * stage to kmsg every 100 ms so the last stage is still in the console ring
 * when the watchdog resets the board.  The same stage id is also printed at
 * each transition for boards where kmsg survives intact.
 *
 * Attempt 6 proved that the probe caller (insmod task) cannot call printk
 * after ng_gpuprops_populate_buffer(): its first post-populate _printk hung
 * forever while the ngbrd kthread kept printing.  Therefore the stage/detail
 * atomics are always updated, but ng_brd_mark() stops printing once
 * ng_brd_quiesce() is called just before populate.  The ngbrd kthread (which
 * never called populate and is proven to print safely) emits transition
 * lines, keepalives, and a final state line on exit.
 */
#define NG_BRD_PERIOD_MS 100

enum ng_brd_stage {
	NG_BRD_NONE = 0,
	NG_BRD_PROBE_ENTER,
	NG_BRD_ALLOC,
	NG_BRD_RESOURCE,
	NG_BRD_WINDOW,
	NG_BRD_IOREMAP,
	NG_BRD_IRQ,
	NG_BRD_VENDOR_BRINGUP,
	NG_BRD_VENDOR_POWER_CTRL_ENABLE,
	NG_BRD_POWER_ON_ENTER,
	NG_BRD_POWER_ON_SKIP,
	NG_BRD_VENDOR_POWER_ON,
	NG_BRD_VENDOR_GED_ON,
	NG_BRD_VENDOR_GPU_ACTIVE_ON,
	NG_BRD_POWER_ON_DONE,
	NG_BRD_PROPS_ENTER,
	NG_BRD_PROP_READ_REG,
	NG_BRD_VENDOR_SHADER_PRESENT,
	NG_BRD_PROPS_DONE,
	NG_BRD_POWER_OFF_ENTER,
	NG_BRD_POWER_OFF_SKIP,
	NG_BRD_VENDOR_GPU_ACTIVE_OFF,
	NG_BRD_VENDOR_GED_OFF,
	NG_BRD_VENDOR_POWER_OFF,
	NG_BRD_POWER_OFF_DONE,
	NG_BRD_VENDOR_WORKING_TABLE,
	NG_BRD_CALCULATE,
	NG_BRD_POPULATE,
	NG_BRD_REGISTER,
	NG_BRD_SYSFS,
	NG_BRD_MISC_REGISTER,
	NG_BRD_PROBE_DONE,
	NG_BRD_IDLE,
	NG_BRD_COUNT
};

static const char * const ng_brd_names[NG_BRD_COUNT] = {
	[NG_BRD_NONE] = "none",
	[NG_BRD_PROBE_ENTER] = "probe_enter",
	[NG_BRD_ALLOC] = "alloc",
	[NG_BRD_RESOURCE] = "resource",
	[NG_BRD_WINDOW] = "window",
	[NG_BRD_IOREMAP] = "ioremap",
	[NG_BRD_IRQ] = "irq",
	[NG_BRD_VENDOR_BRINGUP] = "vendor_bringup",
	[NG_BRD_VENDOR_POWER_CTRL_ENABLE] = "vendor_power_ctrl_enable",
	[NG_BRD_POWER_ON_ENTER] = "power_on_enter",
	[NG_BRD_POWER_ON_SKIP] = "power_on_skip",
	[NG_BRD_VENDOR_POWER_ON] = "vendor_power_control_on",
	[NG_BRD_VENDOR_GED_ON] = "vendor_ged_on",
	[NG_BRD_VENDOR_GPU_ACTIVE_ON] = "vendor_gpu_active_on",
	[NG_BRD_POWER_ON_DONE] = "power_on_done",
	[NG_BRD_PROPS_ENTER] = "props_enter",
	[NG_BRD_PROP_READ_REG] = "prop_read_reg",
	[NG_BRD_VENDOR_SHADER_PRESENT] = "vendor_shader_present",
	[NG_BRD_PROPS_DONE] = "props_done",
	[NG_BRD_POWER_OFF_ENTER] = "power_off_enter",
	[NG_BRD_POWER_OFF_SKIP] = "power_off_skip",
	[NG_BRD_VENDOR_GPU_ACTIVE_OFF] = "vendor_gpu_active_off",
	[NG_BRD_VENDOR_GED_OFF] = "vendor_ged_off",
	[NG_BRD_VENDOR_POWER_OFF] = "vendor_power_control_off",
	[NG_BRD_POWER_OFF_DONE] = "power_off_done",
	[NG_BRD_VENDOR_WORKING_TABLE] = "vendor_working_table",
	[NG_BRD_CALCULATE] = "calculate_props",
	[NG_BRD_POPULATE] = "populate_buffer",
	[NG_BRD_REGISTER] = "register_enter",
	[NG_BRD_SYSFS] = "register_sysfs",
	[NG_BRD_MISC_REGISTER] = "register_misc",
	[NG_BRD_PROBE_DONE] = "probe_done",
	[NG_BRD_IDLE] = "idle",
};

static atomic_t ng_brd_stage = ATOMIC_INIT(NG_BRD_NONE);
static atomic_t ng_brd_detail = ATOMIC_INIT(0);
static atomic_t ng_brd_quiet = ATOMIC_INIT(0);
static atomic_t ng_brd_result = ATOMIC_INIT(0);
static struct task_struct *ng_brd_task;

static const char *ng_brd_name(unsigned int stage)
{
	if (stage < NG_BRD_COUNT && ng_brd_names[stage])
		return ng_brd_names[stage];
	return "unknown";
}

static void ng_brd_mark(enum ng_brd_stage stage, unsigned int detail)
{
	atomic_set(&ng_brd_detail, (int)detail);
	atomic_set(&ng_brd_stage, (int)stage);
	if (!atomic_read(&ng_brd_quiet))
		pr_info("ngbrd: mark stage=%u name=%s detail=0x%x\n",
			(unsigned int)stage, ng_brd_name(stage), detail);
}

/* Called immediately before populate: no printk from the probe caller after. */
static void ng_brd_quiesce(void)
{
	atomic_set(&ng_brd_quiet, 1);
}

static int ng_brd_thread(void *unused)
{
	unsigned int last_stage = NG_BRD_COUNT;
	unsigned int last_detail = 0;

	(void)unused;

	while (!kthread_should_stop()) {
		unsigned int stage = (unsigned int)atomic_read(&ng_brd_stage);
		unsigned int detail = (unsigned int)atomic_read(&ng_brd_detail);

		if (stage != last_stage || detail != last_detail) {
			pr_info("ngbrd: mark stage=%u name=%s detail=0x%x\n",
				stage, ng_brd_name(stage), detail);
			last_stage = stage;
			last_detail = detail;
		}
		pr_info("ngbrd: keepalive stage=%u name=%s detail=0x%x\n",
			stage, ng_brd_name(stage), detail);
		msleep(NG_BRD_PERIOD_MS);
	}

	{
		unsigned int stage = (unsigned int)atomic_read(&ng_brd_stage);
		unsigned int detail = (unsigned int)atomic_read(&ng_brd_detail);

		pr_info("ngbrd: final stage=%u name=%s detail=0x%x result=%d\n",
			stage, ng_brd_name(stage), detail,
			atomic_read(&ng_brd_result));
	}
	return 0;
}

static void ng_brd_start(void)
{
	struct task_struct *task;

	if (ng_brd_task)
		return;

	task = kthread_create_on_node(ng_brd_thread, NULL, NUMA_NO_NODE,
				      "ngbrd");
	if (IS_ERR(task)) {
		pr_warn("ngbrd: kthread_create failed rc=%ld\n", PTR_ERR(task));
		return;
	}
	ng_brd_task = task;
	wake_up_process(task);
}

static void ng_brd_stop(void)
{
	struct task_struct *task = ng_brd_task;

	if (!task)
		return;
	ng_brd_task = NULL;
	kthread_stop(task);
}

static u32 ng_popcount64(u64 v)
{
	u32 count = 0;

	while (v) {
		v &= v - 1;
		count++;
	}
	return count;
}

static u32 ng_read_reg(struct kbase_ng_device *ngd, u32 offset)
{
	ng_brd_mark(NG_BRD_PROP_READ_REG, offset);
	return readl(ngd->base + offset);
}

static int ng_gpuprops_get_props(struct kbase_ng_device *ngd)
{
	struct ng_raw_props *raw = &ngd->props.raw_props;
	u32 lo, hi;
	u64 force_shader_present;
	unsigned int i;

	dev_info(ngd->dev, "ngprobe: props read begin\n");
	ng_brd_mark(NG_BRD_PROPS_ENTER, 0);

	raw->gpu_id = ng_read_reg(ngd, NG_REG_GPU_ID);
	if (raw->gpu_id == 0)
		return -EIO;

	raw->l2_features = ng_read_reg(ngd, NG_REG_L2_FEATURES);
	raw->tiler_features = ng_read_reg(ngd, NG_REG_TILER_FEATURES);
	raw->mem_features = ng_read_reg(ngd, NG_REG_MEM_FEATURES);
	raw->mmufeat = ng_read_reg(ngd, NG_REG_MMUF);
	raw->as_present = ng_read_reg(ngd, NG_REG_AS_PRESENT);
	raw->js_present = 0;
	for (i = 0; i < NG_MAX_JOB_SLOTS; i++)
		raw->js_features[i] = 0;

	for (i = 0; i < NG_NUM_TEXTURE_FEATURES; i++)
		raw->texture_features[i] =
			ng_read_reg(ngd, NG_REG_TEXTURE_FEATURES(i));

	raw->thread_max_threads = ng_read_reg(ngd, NG_REG_THREAD_MAX_THREADS);
	raw->thread_max_workgroup_size =
		ng_read_reg(ngd, NG_REG_THREAD_MAX_WORKGROUP_SIZE);
	raw->thread_max_barrier_size =
		ng_read_reg(ngd, NG_REG_THREAD_MAX_BARRIER_SIZE);
	raw->thread_features = ng_read_reg(ngd, NG_REG_THREAD_FEATURES);
	raw->thread_tls_alloc = ng_read_reg(ngd, NG_REG_THREAD_TLS_ALLOC);

	lo = ng_read_reg(ngd, NG_REG_SHADER_PRESENT_LO);
	hi = ng_read_reg(ngd, NG_REG_SHADER_PRESENT_HI);
	raw->shader_present = ((u64)hi << 32) + lo;

	force_shader_present = 0;
	if (ngd->bringup == 0) {
		dev_info(ngd->dev,
			 "ngprobe: gpufreq_get_shader_present begin\n");
		ng_brd_mark(NG_BRD_VENDOR_SHADER_PRESENT, 0);
		force_shader_present = (u64)gpufreq_get_shader_present();
		dev_info(ngd->dev,
			 "ngprobe: gpufreq_get_shader_present=0x%x\n",
			 (unsigned int)force_shader_present);
	}

	if (force_shader_present != 0 &&
	    (force_shader_present != raw->shader_present) &&
	    (force_shader_present & raw->shader_present)) {
		u64 raw_shader = raw->shader_present;

		dev_info(ngd->dev,
			 "Force shader_present from 0x%llX to 0x%llX",
			 (unsigned long long)raw_shader,
			 (unsigned long long)(force_shader_present &
					      raw_shader));
		raw->shader_present = raw_shader & force_shader_present;

		/* M3.1 reuses the raw register dump for curr_config. */
		dev_info(ngd->dev,
			 "Force curr_config shader_present from 0x%llX to 0x%llX",
			 (unsigned long long)raw_shader,
			 (unsigned long long)(force_shader_present &
					      raw_shader));
	}

	lo = ng_read_reg(ngd, NG_REG_TILER_PRESENT_LO);
	hi = ng_read_reg(ngd, NG_REG_TILER_PRESENT_HI);
	raw->tiler_present = ((u64)hi << 32) + lo;

	lo = ng_read_reg(ngd, NG_REG_L2_PRESENT_LO);
	hi = ng_read_reg(ngd, NG_REG_L2_PRESENT_HI);
	raw->l2_present = ((u64)hi << 32) + lo;

	lo = ng_read_reg(ngd, NG_REG_STACK_PRESENT_LO);
	hi = ng_read_reg(ngd, NG_REG_STACK_PRESENT_HI);
	raw->stack_present = ((u64)hi << 32) + lo;

	if (raw->gpu_id >= NG_GPU_FEATURES_MIN_GPU_ID) {
		lo = ng_read_reg(ngd, NG_REG_GPU_FEATURES_LO);
		hi = ng_read_reg(ngd, NG_REG_GPU_FEATURES_HI);
		raw->gpu_features = ((u64)hi << 32) + lo;
	} else {
		raw->gpu_features = 0;
	}

	/*
	 * Stock kbase_gpuprops_set_features() first stores
	 * coherency_features | BIT(COHERENCY_NONE), then probe calls
	 * kbase_device_coherency_init(), which overwrites
	 * raw_props.coherency_mode with kbdev->system_coherency.  The
	 * 13000000.mali DT node has neither "system-coherency" nor
	 * "dma-coherent", so stock resolves to COHERENCY_NONE (31 = 0x1f).
	 * Keep the COHERENCY_FEATURES read for read-order parity, but expose
	 * the resolved coherency mode in the 723-byte property buffer.
	 */
	(void)ng_read_reg(ngd, NG_REG_COHERENCY_FEATURES);
	raw->coherency_mode = NG_COHERENCY_NONE;
	raw->core_features = ng_read_reg(ngd, NG_REG_CORE_FEATURES);

	dev_info(ngd->dev,
		 "ngprobe: props read done gpu_id=0x%x shader_present=0x%llx\n",
		 raw->gpu_id, (unsigned long long)raw->shader_present);
	ng_brd_mark(NG_BRD_PROPS_DONE, raw->gpu_id);

	return 0;
}

static void ng_gpuprops_construct_coherent_groups(struct ng_base_gpu_props *props)
{
	u64 group_present;
	u64 first_set, first_set_prev, group_mask;
	struct ng_coherent_group *current_group;
	u32 num_groups = 0;

	props->coherency_info.coherency = props->raw_props.mem_features;
	props->coherency_info.num_core_groups =
		ng_popcount64(props->raw_props.l2_present);

	if (props->coherency_info.coherency & 0x1U)
		group_present = props->raw_props.l2_present;
	else
		group_present = props->raw_props.shader_present;

	current_group = props->coherency_info.group;
	first_set = group_present & ~(group_present - 1);

	while (group_present != 0 && num_groups < NG_MAX_COHERENT_GROUPS) {
		group_present -= first_set;
		first_set_prev = first_set;

		first_set = group_present & ~(group_present - 1);
		group_mask = (first_set - 1) & ~(first_set_prev - 1);

		current_group->core_mask =
			group_mask & props->raw_props.shader_present;
		current_group->num_cores =
			(u16)ng_popcount64(current_group->core_mask);

		num_groups++;
		current_group++;
	}

	if (group_present != 0)
		pr_warn("Too many coherent groups (keeping only %d groups).\n",
			NG_MAX_COHERENT_GROUPS);

	props->coherency_info.num_groups = num_groups;
}

static void ng_gpuprops_calculate_props(struct kbase_ng_device *ngd)
{
	struct ng_base_gpu_props *props = &ngd->props;
	struct ng_raw_props *raw = &props->raw_props;
	unsigned int i;

	props->core_props.version_status = raw->gpu_id & 0xFU;
	props->core_props.minor_revision = (raw->gpu_id >> 4) & 0xFFU;
	props->core_props.major_revision = (raw->gpu_id >> 12) & 0xFU;
	props->core_props.product_id = (raw->gpu_id >> 16) & 0xFFFFU;
	props->core_props.log2_program_counter_size = NG_PC_SIZE_LOG2;
	props->core_props.gpu_available_memory_size =
		(u64)totalram_pages() << PAGE_SHIFT;

	for (i = 0; i < NG_NUM_TEXTURE_FEATURES; i++)
		props->core_props.texture_features[i] =
			raw->texture_features[i];

	props->l2_props.log2_line_size = raw->l2_features & 0xFFU;
	props->l2_props.log2_cache_size = (raw->l2_features >> 16) & 0xFFU;
	props->l2_props.num_l2_slices =
		((raw->mem_features >> 8) & 0xFU) + 1;

	props->tiler_props.bin_size_bytes = 1U << (raw->tiler_features & 0x3FU);
	props->tiler_props.max_active_levels =
		(raw->tiler_features >> 8) & 0xFU;

	if (raw->thread_max_threads == 0)
		props->thread_props.max_threads = NG_THREAD_MT_DEFAULT;
	else
		props->thread_props.max_threads = raw->thread_max_threads;

	if (raw->thread_max_workgroup_size == 0)
		props->thread_props.max_workgroup_size =
			NG_THREAD_MWS_DEFAULT;
	else
		props->thread_props.max_workgroup_size =
			raw->thread_max_workgroup_size;

	if (raw->thread_max_barrier_size == 0)
		props->thread_props.max_barrier_size =
			NG_THREAD_MBS_DEFAULT;
	else
		props->thread_props.max_barrier_size =
			raw->thread_max_barrier_size;

	if (raw->thread_tls_alloc == 0)
		props->thread_props.tls_alloc =
			props->thread_props.max_threads;
	else
		props->thread_props.tls_alloc = raw->thread_tls_alloc;

	props->thread_props.max_registers =
		raw->thread_features & 0x3FFFFFU;
	props->thread_props.impl_tech =
		(raw->thread_features >> 22) & 0x3U;
	props->thread_props.max_task_queue =
		(raw->thread_features >> 24) & 0xFFU;
	props->thread_props.max_thread_group_split = 0;

	if (props->thread_props.max_registers == 0) {
		props->thread_props.max_registers = NG_THREAD_MR_DEFAULT;
		props->thread_props.max_task_queue = NG_THREAD_MTQ_DEFAULT;
		props->thread_props.max_thread_group_split =
			NG_THREAD_MTGS_DEFAULT;
	}

	/* LTUX lacks BASE_HW_FEATURE_THREAD_GROUP_SPLIT. */
	props->thread_props.max_thread_group_split = 0;

	ng_gpuprops_construct_coherent_groups(props);
}

static const struct {
	u32 type;
	size_t offset;
	int size;
} ng_property_mapping[] = {
#define NG_PROP(name, member) \
	{ name, offsetof(struct ng_base_gpu_props, member), \
	  sizeof(((struct ng_base_gpu_props *)0)->member) }
	NG_PROP(NG_GPUPROP_PRODUCT_ID, core_props.product_id),
	NG_PROP(NG_GPUPROP_VERSION_STATUS, core_props.version_status),
	NG_PROP(NG_GPUPROP_MINOR_REVISION, core_props.minor_revision),
	NG_PROP(NG_GPUPROP_MAJOR_REVISION, core_props.major_revision),
	NG_PROP(NG_GPUPROP_GPU_FREQ_KHZ_MAX, core_props.gpu_freq_khz_max),
	NG_PROP(NG_GPUPROP_LOG2_PROGRAM_COUNTER_SIZE,
		core_props.log2_program_counter_size),
	NG_PROP(NG_GPUPROP_TEXTURE_FEATURES_0,
		core_props.texture_features[0]),
	NG_PROP(NG_GPUPROP_TEXTURE_FEATURES_1,
		core_props.texture_features[1]),
	NG_PROP(NG_GPUPROP_TEXTURE_FEATURES_2,
		core_props.texture_features[2]),
	NG_PROP(NG_GPUPROP_TEXTURE_FEATURES_3,
		core_props.texture_features[3]),
	NG_PROP(NG_GPUPROP_GPU_AVAILABLE_MEMORY_SIZE,
		core_props.gpu_available_memory_size),
	{ NG_GPUPROP_NUM_EXEC_ENGINES, SIZE_MAX, sizeof(u8) },
	NG_PROP(NG_GPUPROP_L2_LOG2_LINE_SIZE, l2_props.log2_line_size),
	NG_PROP(NG_GPUPROP_L2_LOG2_CACHE_SIZE, l2_props.log2_cache_size),
	NG_PROP(NG_GPUPROP_L2_NUM_L2_SLICES, l2_props.num_l2_slices),
	NG_PROP(NG_GPUPROP_TILER_BIN_SIZE_BYTES, tiler_props.bin_size_bytes),
	NG_PROP(NG_GPUPROP_TILER_MAX_ACTIVE_LEVELS,
		tiler_props.max_active_levels),
	NG_PROP(NG_GPUPROP_MAX_THREADS, thread_props.max_threads),
	NG_PROP(NG_GPUPROP_MAX_WORKGROUP_SIZE,
		thread_props.max_workgroup_size),
	NG_PROP(NG_GPUPROP_MAX_BARRIER_SIZE,
		thread_props.max_barrier_size),
	NG_PROP(NG_GPUPROP_MAX_REGISTERS, thread_props.max_registers),
	NG_PROP(NG_GPUPROP_MAX_TASK_QUEUE, thread_props.max_task_queue),
	NG_PROP(NG_GPUPROP_MAX_THREAD_GROUP_SPLIT,
		thread_props.max_thread_group_split),
	NG_PROP(NG_GPUPROP_IMPL_TECH, thread_props.impl_tech),
	NG_PROP(NG_GPUPROP_TLS_ALLOC, thread_props.tls_alloc),
	NG_PROP(NG_GPUPROP_RAW_SHADER_PRESENT, raw_props.shader_present),
	NG_PROP(NG_GPUPROP_RAW_TILER_PRESENT, raw_props.tiler_present),
	NG_PROP(NG_GPUPROP_RAW_L2_PRESENT, raw_props.l2_present),
	NG_PROP(NG_GPUPROP_RAW_STACK_PRESENT, raw_props.stack_present),
	NG_PROP(NG_GPUPROP_RAW_L2_FEATURES, raw_props.l2_features),
	NG_PROP(NG_GPUPROP_RAW_CORE_FEATURES, raw_props.core_features),
	NG_PROP(NG_GPUPROP_RAW_MEM_FEATURES, raw_props.mem_features),
	NG_PROP(NG_GPUPROP_RAW_MMUF, raw_props.mmufeat),
	NG_PROP(NG_GPUPROP_RAW_AS_PRESENT, raw_props.as_present),
	NG_PROP(NG_GPUPROP_RAW_JS_PRESENT, raw_props.js_present),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_0, raw_props.js_features[0]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_1, raw_props.js_features[1]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_2, raw_props.js_features[2]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_3, raw_props.js_features[3]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_4, raw_props.js_features[4]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_5, raw_props.js_features[5]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_6, raw_props.js_features[6]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_7, raw_props.js_features[7]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_8, raw_props.js_features[8]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_9, raw_props.js_features[9]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_10, raw_props.js_features[10]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_11, raw_props.js_features[11]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_12, raw_props.js_features[12]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_13, raw_props.js_features[13]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_14, raw_props.js_features[14]),
	NG_PROP(NG_GPUPROP_RAW_JS_FEATURES_15, raw_props.js_features[15]),
	NG_PROP(NG_GPUPROP_RAW_TILER_FEATURES, raw_props.tiler_features),
	NG_PROP(NG_GPUPROP_RAW_TEXTURE_FEATURES_0,
		raw_props.texture_features[0]),
	NG_PROP(NG_GPUPROP_RAW_TEXTURE_FEATURES_1,
		raw_props.texture_features[1]),
	NG_PROP(NG_GPUPROP_RAW_TEXTURE_FEATURES_2,
		raw_props.texture_features[2]),
	NG_PROP(NG_GPUPROP_RAW_TEXTURE_FEATURES_3,
		raw_props.texture_features[3]),
	NG_PROP(NG_GPUPROP_RAW_GPU_ID, raw_props.gpu_id),
	NG_PROP(NG_GPUPROP_RAW_THREAD_MAX_THREADS,
		raw_props.thread_max_threads),
	NG_PROP(NG_GPUPROP_RAW_THREAD_MAX_WORKGROUP_SIZE,
		raw_props.thread_max_workgroup_size),
	NG_PROP(NG_GPUPROP_RAW_THREAD_MAX_BARRIER_SIZE,
		raw_props.thread_max_barrier_size),
	NG_PROP(NG_GPUPROP_RAW_THREAD_FEATURES, raw_props.thread_features),
	NG_PROP(NG_GPUPROP_RAW_COHERENCY_MODE, raw_props.coherency_mode),
	NG_PROP(NG_GPUPROP_RAW_THREAD_TLS_ALLOC,
		raw_props.thread_tls_alloc),
	NG_PROP(NG_GPUPROP_RAW_GPU_FEATURES, raw_props.gpu_features),
	NG_PROP(NG_GPUPROP_COHERENCY_NUM_GROUPS,
		coherency_info.num_groups),
	NG_PROP(NG_GPUPROP_COHERENCY_NUM_CORE_GROUPS,
		coherency_info.num_core_groups),
	NG_PROP(NG_GPUPROP_COHERENCY_COHERENCY,
		coherency_info.coherency),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_0, coherency_info.group[0].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_1, coherency_info.group[1].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_2, coherency_info.group[2].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_3, coherency_info.group[3].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_4, coherency_info.group[4].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_5, coherency_info.group[5].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_6, coherency_info.group[6].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_7, coherency_info.group[7].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_8, coherency_info.group[8].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_9, coherency_info.group[9].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_10, coherency_info.group[10].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_11, coherency_info.group[11].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_12, coherency_info.group[12].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_13, coherency_info.group[13].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_14, coherency_info.group[14].core_mask),
	NG_PROP(NG_GPUPROP_COHERENCY_GROUP_15, coherency_info.group[15].core_mask),
#undef NG_PROP
};

static int ng_gpuprops_populate_buffer(struct kbase_ng_device *ngd)
{
	struct ng_base_gpu_props *props = &ngd->props;
	u32 count = (u32)ARRAY_SIZE(ng_property_mapping);
	u32 i;
	u32 size = 0;
	u8 *p;

	BUILD_BUG_ON(sizeof(struct ng_base_gpu_props) != 544);
	BUILD_BUG_ON(sizeof(struct ng_core_props) != 48);
	BUILD_BUG_ON(sizeof(struct ng_l2_props) != 8);
	BUILD_BUG_ON(sizeof(struct ng_tiler_props) != 8);
	BUILD_BUG_ON(sizeof(struct ng_thread_props) != 24);
	BUILD_BUG_ON(sizeof(struct ng_raw_props) != 176);
	BUILD_BUG_ON(sizeof(struct ng_coherent_group) != 16);
	BUILD_BUG_ON(sizeof(struct ng_coherent_info) != 272);
	BUILD_BUG_ON(offsetof(struct ng_base_gpu_props, core_props) != 0);
	BUILD_BUG_ON(offsetof(struct ng_base_gpu_props, l2_props) != 48);
	BUILD_BUG_ON(offsetof(struct ng_base_gpu_props, unused_1) != 56);
	BUILD_BUG_ON(offsetof(struct ng_base_gpu_props, tiler_props) != 64);
	BUILD_BUG_ON(offsetof(struct ng_base_gpu_props, thread_props) != 72);
	BUILD_BUG_ON(offsetof(struct ng_base_gpu_props, raw_props) != 96);
	BUILD_BUG_ON(offsetof(struct ng_base_gpu_props, coherency_info) != 272);
	BUILD_BUG_ON(offsetof(struct ng_base_gpu_props,
			      core_props.gpu_available_memory_size) != 40);
	BUILD_BUG_ON(offsetof(struct ng_base_gpu_props,
			      raw_props.mmufeat) != 140);
	BUILD_BUG_ON(offsetof(struct ng_base_gpu_props,
			      raw_props.gpu_features) != 264);
	BUILD_BUG_ON(ARRAY_SIZE(ng_property_mapping) != 83);

	for (i = 0; i < count; i++)
		size += 4 + ng_property_mapping[i].size;

	if (size != NG_PROP_BUFFER_SIZE)
		return -EINVAL;

	p = ngd->prop_buffer;

#define NG_WRITE_U8(v) (*p++ = (u8)((v) & 0xFF))
#define NG_WRITE_U16(v) do { NG_WRITE_U8(v); NG_WRITE_U8((v) >> 8); } while (0)
#define NG_WRITE_U32(v) do { NG_WRITE_U16(v); NG_WRITE_U16((v) >> 16); } while (0)
#define NG_WRITE_U64(v) do { NG_WRITE_U32(v); NG_WRITE_U32((v) >> 32); } while (0)

	for (i = 0; i < count; i++) {
		u32 type = ng_property_mapping[i].type;
		u8 type_size;
		const size_t offset = ng_property_mapping[i].offset;
		const u64 dummy_backwards_compat_value = 0;
		const void *field;

		if (offset < sizeof(struct ng_base_gpu_props))
			field = ((const u8 *)props) + offset;
		else
			field = &dummy_backwards_compat_value;

		switch (ng_property_mapping[i].size) {
		case 1:
			type_size = 0;
			break;
		case 2:
			type_size = 1;
			break;
		case 4:
			type_size = 2;
			break;
		case 8:
			type_size = 3;
			break;
		default:
			return -EINVAL;
		}

		NG_WRITE_U32((type << 2) | type_size);

		switch (type_size) {
		case 0:
			NG_WRITE_U8(*((const u8 *)field));
			break;
		case 1:
			NG_WRITE_U16(*((const u16 *)field));
			break;
		case 2:
			NG_WRITE_U32(*((const u32 *)field));
			break;
		case 3:
			NG_WRITE_U64(*((const u64 *)field));
			break;
		default:
			return -EINVAL;
		}
	}

#undef NG_WRITE_U8
#undef NG_WRITE_U16
#undef NG_WRITE_U32
#undef NG_WRITE_U64

	if ((size_t)(p - ngd->prop_buffer) != NG_PROP_BUFFER_SIZE)
		return -EINVAL;

	ngd->prop_buffer_size = NG_PROP_BUFFER_SIZE;
	return 0;
}

static int ng_power_on(struct kbase_ng_device *ngd)
{
	int ret;

	ng_brd_mark(NG_BRD_POWER_ON_ENTER, 0);
	if (ngd->bringup != 0 || ngd->power_enable == 0) {
		ng_brd_mark(NG_BRD_POWER_ON_SKIP, ngd->bringup);
		dev_info(ngd->dev,
			 "ngprobe: power_on skip bringup=%u ctrl_enable=%u\n",
			 ngd->bringup, ngd->power_enable);
		ngd->owned = false;
		ngd->powered = true;
		return 0;
	}

	dev_info(ngd->dev, "ngprobe: gpufreq_power_control(ON) begin\n");
	ng_brd_mark(NG_BRD_VENDOR_POWER_ON, NG_GPU_PWR_ON);
	ret = gpufreq_power_control(NG_GPU_PWR_ON);
	dev_info(ngd->dev, "ngprobe: gpufreq_power_control(ON) ret=%d\n", ret);
	if (ret < 0)
		return ret;

	ngd->owned = true;
	ngd->powered = true;

	dev_info(ngd->dev,
		 "ngprobe: ged_dvfs_gpu_clock_switch_notify(ON) begin\n");
	ng_brd_mark(NG_BRD_VENDOR_GED_ON, NG_GED_POWER_ON);
	ged_dvfs_gpu_clock_switch_notify(NG_GED_POWER_ON);
	dev_info(ngd->dev,
		 "ngprobe: ged_dvfs_gpu_clock_switch_notify(ON) done\n");

	dev_info(ngd->dev, "ngprobe: mtk_notify_gpu_power_change(1) begin\n");
	ng_brd_mark(NG_BRD_VENDOR_GPU_ACTIVE_ON, 1);
	mtk_notify_gpu_power_change(1);
	dev_info(ngd->dev, "ngprobe: mtk_notify_gpu_power_change(1) done\n");
	return 0;
}

static void ng_power_off(struct kbase_ng_device *ngd)
{
	int ret;

	ng_brd_mark(NG_BRD_POWER_OFF_ENTER, 0);
	if (!ngd->owned || !ngd->powered) {
		ng_brd_mark(NG_BRD_POWER_OFF_SKIP, 0);
		if (ngd->owned || ngd->powered)
			dev_info(ngd->dev,
				 "ngprobe: power_off skip owned=%d powered=%d\n",
				 ngd->owned, ngd->powered);
		return;
	}

	dev_info(ngd->dev, "ngprobe: mtk_notify_gpu_power_change(0) begin\n");
	ng_brd_mark(NG_BRD_VENDOR_GPU_ACTIVE_OFF, 0);
	mtk_notify_gpu_power_change(0);
	dev_info(ngd->dev, "ngprobe: mtk_notify_gpu_power_change(0) done\n");

	dev_info(ngd->dev,
		 "ngprobe: ged_dvfs_gpu_clock_switch_notify(OFF) begin\n");
	ng_brd_mark(NG_BRD_VENDOR_GED_OFF, NG_GED_POWER_OFF);
	ged_dvfs_gpu_clock_switch_notify(NG_GED_POWER_OFF);
	dev_info(ngd->dev,
		 "ngprobe: ged_dvfs_gpu_clock_switch_notify(OFF) done\n");

	dev_info(ngd->dev, "ngprobe: gpufreq_power_control(OFF) begin\n");
	ng_brd_mark(NG_BRD_VENDOR_POWER_OFF, NG_GPU_PWR_OFF);
	ret = gpufreq_power_control(NG_GPU_PWR_OFF);
	dev_info(ngd->dev, "ngprobe: gpufreq_power_control(OFF) ret=%d\n", ret);
	if (ret < 0)
		dev_warn(ngd->dev, "GPU power off failed ret=%d\n", ret);

	ngd->powered = false;
	ngd->owned = false;
	ng_brd_mark(NG_BRD_POWER_OFF_DONE, (unsigned int)ret);
}

static const struct {
	u32 id;
	const char *name;
} ng_product_names[] = {
	{ 0x6000, "Mali-G71" },		/* TMIX */
	{ 0x6001, "Mali-G72" },		/* THEX */
	{ 0x7000, "Mali-G51" },		/* TSIX */
	{ 0x7001, "Mali-G76" },		/* TNOX */
	{ 0x7003, "Mali-G31" },		/* TDVX */
	{ 0x7002, "Mali-G52" },		/* TGOX */
	{ 0x9000, "Mali-G77" },		/* TTRX */
	{ 0x9002, "Mali-G78" },		/* TBEX */
	{ 0x9005, "Mali-G78AE" },	/* TBAX */
	{ 0x9004, "Mali-G68" },		/* LBEX */
	{ 0x9001, "Mali-G57" },		/* TNAX */
	{ 0xA002, "Mali-G710" },	/* TODX */
	{ 0xA007, "Mali-G610" },	/* LODX */
	{ 0xA003, "Mali-G510" },	/* TGRX */
	{ 0xA004, "Mali-G310" },	/* TVAX */
	{ 0xB003, "Mali-G615" },	/* LTUX */
	{ 0xC001, "Mali-G620" },	/* LTIX */
};

static ssize_t gpuinfo_show(struct device *dev,
			    struct device_attribute *attr, char *buf)
{
	struct kbase_ng_device *ngd = dev_get_drvdata(dev);
	const char *product_name = "(Unknown Mali GPU)";
	u32 gpu_id;
	u32 product_id;
	u32 product_id_mask;
	unsigned int i;

	(void)attr;

	if (!ngd)
		return -ENODEV;

	gpu_id = ngd->props.raw_props.gpu_id;
	product_id = gpu_id >> NG_GPU_ID_PRODUCT_SHIFT;
	product_id_mask = NG_GPU_ID_MODEL_MASK;

	for (i = 0; i < ARRAY_SIZE(ng_product_names); i++) {
		if ((ng_product_names[i].id & product_id_mask) ==
		    (product_id & product_id_mask)) {
			product_name = ng_product_names[i].name;
			break;
		}
	}

	return scnprintf(buf, PAGE_SIZE, "%s %d cores r%dp%d 0x%04X\n",
			 product_name, (int)ngd->num_cores,
			 (int)((gpu_id & NG_GPU_ID_MAJOR_MASK) >>
			       NG_GPU_ID_MAJOR_SHIFT),
			 (int)((gpu_id & NG_GPU_ID_MINOR_MASK) >>
			       NG_GPU_ID_MINOR_SHIFT),
			 product_id);
}

static DEVICE_ATTR_RO(gpuinfo);

static struct attribute *ng_attrs[] = {
	&dev_attr_gpuinfo.attr,
	NULL,
};

static const struct attribute_group ng_attr_group = {
	.attrs = ng_attrs,
};

static bool ng_supports_system_monitor(unsigned long api_version)
{
	return api_version >= NG_API_VERSION(1, 0);
}

static int ng_file_set_api_version(struct kbase_ng_file *kfile,
				   u16 major, u16 minor)
{
	if (atomic_cmpxchg(&kfile->setup_state, NG_FILE_NEED_VSN,
			   NG_FILE_VSN_IN_PROGRESS) != NG_FILE_NEED_VSN)
		return -EPERM;

	kfile->api_version = NG_API_VERSION(major, minor);
	atomic_set(&kfile->setup_state, NG_FILE_NEED_CTX);
	return 0;
}

static unsigned long ng_file_get_api_version(struct kbase_ng_file *kfile)
{
	if (atomic_read(&kfile->setup_state) < NG_FILE_NEED_CTX)
		return 0;
	return kfile->api_version;
}

static int ng_file_create_kctx(struct kbase_ng_file *kfile, u32 flags)
{
	(void)flags;

	if (atomic_cmpxchg(&kfile->setup_state, NG_FILE_NEED_CTX,
			   NG_FILE_CTX_IN_PROGRESS) != NG_FILE_NEED_CTX)
		return -EPERM;

	/* M3.1 context is a non-NULL sentinel; no GPU context is allocated. */
	kfile->kctx = (void *)kfile;
	atomic_set(&kfile->setup_state, NG_FILE_COMPLETE);
	return 0;
}

static void *ng_file_get_kctx_if_setup_complete(struct kbase_ng_file *kfile)
{
	if (!kfile ||
	    atomic_read(&kfile->setup_state) != NG_FILE_COMPLETE ||
	    !kfile->kctx)
		return NULL;
	return kfile->kctx;
}

static struct kbase_ng_file *ng_file_new(struct kbase_ng_device *ngd,
					 struct file *filp)
{
	struct kbase_ng_file *kfile = kmalloc(sizeof(*kfile), GFP_KERNEL);

	if (kfile) {
		kfile->ngd = ngd;
		kfile->filp = filp;
		kfile->kctx = NULL;
		kfile->api_version = 0;
		atomic_set(&kfile->setup_state, NG_FILE_NEED_VSN);
	}
	return kfile;
}

static void ng_open_ref_drop(struct kbase_ng_device *ngd)
{
	struct device *dev = ngd->dev;
	bool free_ngd = false;

	mutex_lock(&kbase_ng_dev_lock);
	ngd->refcnt--;
	if (ngd->refcnt == 0 && ngd->teardown_done)
		free_ngd = true;
	mutex_unlock(&kbase_ng_dev_lock);

	put_device(dev);
	if (free_ngd)
		kfree(ngd);
}

static void ng_file_delete(struct kbase_ng_file *kfile)
{
	struct kbase_ng_device *ngd;

	if (!kfile)
		return;

	kfile->filp->private_data = NULL;
	ngd = kfile->ngd;

	if (atomic_read(&kfile->setup_state) == NG_FILE_COMPLETE) {
		/* Sentinel-only context; nothing to tear down. */
	}

	ng_open_ref_drop(ngd);
	kfree(kfile);
}

static int ng_open(struct inode *inode, struct file *filp)
{
	struct kbase_ng_device *ngd = NULL;
	struct kbase_ng_device *tmp;
	struct kbase_ng_file *kfile;
	int minor = iminor(inode);

	mutex_lock(&kbase_ng_dev_lock);
	list_for_each_entry(tmp, &kbase_ng_dev_list, entry) {
		if (tmp->mdev.minor == minor || minor == -1) {
			if (get_device(tmp->dev)) {
				tmp->refcnt++;
				ngd = tmp;
			}
			break;
		}
	}
	mutex_unlock(&kbase_ng_dev_lock);

	if (!ngd)
		return -ENODEV;

	kfile = ng_file_new(ngd, filp);
	if (!kfile) {
		ng_open_ref_drop(ngd);
		return -ENOMEM;
	}

	filp->private_data = kfile;
	filp->f_mode |= FMODE_UNSIGNED_OFFSET;
	return 0;
}

static int ng_release(struct inode *inode, struct file *filp)
{
	struct kbase_ng_file *kfile = filp->private_data;

	(void)inode;
	ng_file_delete(kfile);
	return 0;
}

static int ng_api_handshake(struct kbase_ng_file *kfile,
			    struct ng_ioctl_version_check *version)
{
	int err;

	switch (version->major) {
	case NG_BASE_UK_VERSION_MAJOR:
		if (version->minor > NG_BASE_UK_VERSION_MINOR)
			version->minor = NG_BASE_UK_VERSION_MINOR;
		break;
	default:
		version->major = NG_BASE_UK_VERSION_MAJOR;
		version->minor = NG_BASE_UK_VERSION_MINOR;
		break;
	}

	err = ng_file_set_api_version(kfile, version->major, version->minor);
	if (err)
		return err;

	if (!ng_supports_system_monitor(ng_file_get_api_version(kfile)))
		err = ng_file_create_kctx(kfile,
					  NG_CONTEXT_SYSTEM_MONITOR_DISABLED);
	return err;
}

static int ng_api_handshake_dummy(struct kbase_ng_file *kfile,
				  struct ng_ioctl_version_check *version)
{
	(void)kfile;
	(void)version;
	return -EPERM;
}

static int ng_api_set_flags(struct kbase_ng_file *kfile,
			    struct ng_ioctl_set_flags *flags)
{
	unsigned long api_version = ng_file_get_api_version(kfile);

	if (flags->create_flags !=
	    (flags->create_flags & NG_CONTEXT_CREATE_KERNEL_FLAGS))
		return -EINVAL;

	if (ng_supports_system_monitor(api_version))
		return ng_file_create_kctx(kfile, flags->create_flags);

	if (!ng_file_get_kctx_if_setup_complete(kfile))
		return -EPERM;
	return 0;
}

static int ng_api_get_gpuprops(struct kbase_ng_file *kfile,
			       struct ng_ioctl_get_gpuprops *get_props)
{
	struct kbase_ng_device *ngd = kfile->ngd;

	if (get_props->flags != 0) {
		dev_err(ngd->dev, "Unsupported flags to get_gpuprops");
		return -EINVAL;
	}

	if (get_props->size == 0)
		return ngd->prop_buffer_size;
	if (get_props->size < ngd->prop_buffer_size)
		return -EINVAL;

	if (copy_to_user(u64_to_user_ptr(get_props->buffer),
			 ngd->prop_buffer, ngd->prop_buffer_size))
		return -EFAULT;
	return ngd->prop_buffer_size;
}

static const char ng_ddk_version_string[] = "K:r44p1-01eac0(GPL)";

static int ng_api_get_ddk_version(struct kbase_ng_file *kfile,
				  struct ng_ioctl_get_ddk_version *version)
{
	int len = sizeof(ng_ddk_version_string);

	(void)kfile;
	BUILD_BUG_ON(sizeof(ng_ddk_version_string) != 20);

	if (version->version_buffer == 0)
		return len;
	if (version->size < (u32)len)
		return -EOVERFLOW;

	if (copy_to_user(u64_to_user_ptr(version->version_buffer),
			 ng_ddk_version_string, len))
		return -EFAULT;
	return len;
}

static int ng_api_disjoint_query(struct kbase_ng_file *kfile,
				 struct ng_ioctl_disjoint_query *query)
{
	(void)kfile;
	query->counter = 0;
	return 0;
}

static int ng_api_get_cpu_gpu_timeinfo(struct kbase_ng_file *kfile,
				       union ng_ioctl_timeinfo *timeinfo)
{
	struct kbase_ng_device *ngd = kfile->ngd;
	u32 flags = timeinfo->in.request_flags;
	struct timespec64 ts = { 0 };
	u64 timestamp = 0;
	u64 cycle_cnt = 0;
	u32 lo, hi;

	mutex_lock(&ngd->pm_lock);
	if (ngd->removed) {
		mutex_unlock(&ngd->pm_lock);
		return -ENODEV;
	}

	if (ngd->powered) {
		if (flags & 0x2U) {
			hi = ng_read_reg(ngd, NG_REG_TIMESTAMP_HI);
			lo = ng_read_reg(ngd, NG_REG_TIMESTAMP_LO);
			timestamp = ((u64)hi << 32) + lo;
		}
		if (flags & 0x4U) {
			hi = ng_read_reg(ngd, NG_REG_CYCLE_COUNT_HI);
			lo = ng_read_reg(ngd, NG_REG_CYCLE_COUNT_LO);
			cycle_cnt = ((u64)hi << 32) + lo;
		}
	}

	if (flags & 0x1U)
		ktime_get_raw_ts64(&ts);

	mutex_unlock(&ngd->pm_lock);

	if (flags & 0x2U)
		timeinfo->out.timestamp = timestamp;
	if (flags & 0x4U)
		timeinfo->out.cycle_counter = cycle_cnt;
	if (flags & 0x1U) {
		timeinfo->out.sec = (u64)ts.tv_sec;
		timeinfo->out.nsec = (u32)ts.tv_nsec;
	}
	return 0;
}

static int ng_api_context_priority_check(struct kbase_ng_file *kfile,
					 struct ng_ioctl_context_priority_check *p)
{
	(void)kfile;
	(void)p;
	return 0;
}

#define NG_HANDLE_IN(want_cmd, type, fn) do { \
	type args; \
	BUILD_BUG_ON(_IOC_DIR(want_cmd) != _IOC_WRITE); \
	BUILD_BUG_ON(_IOC_SIZE(want_cmd) != sizeof(args)); \
	if (copy_from_user(&args, uarg, sizeof(args))) \
		return -EFAULT; \
	return fn(kfile, &args); \
} while (0)

#define NG_HANDLE_OUT(want_cmd, type, fn) do { \
	type args; \
	int ret; \
	BUILD_BUG_ON(_IOC_DIR(want_cmd) != _IOC_READ); \
	BUILD_BUG_ON(_IOC_SIZE(want_cmd) != sizeof(args)); \
	memset(&args, 0, sizeof(args)); \
	ret = fn(kfile, &args); \
	if (copy_to_user(uarg, &args, sizeof(args))) \
		return -EFAULT; \
	return ret; \
} while (0)

#define NG_HANDLE_INOUT(want_cmd, type, fn) do { \
	type args; \
	int ret; \
	BUILD_BUG_ON(_IOC_DIR(want_cmd) != (_IOC_READ | _IOC_WRITE)); \
	BUILD_BUG_ON(_IOC_SIZE(want_cmd) != sizeof(args)); \
	if (copy_from_user(&args, uarg, sizeof(args))) \
		return -EFAULT; \
	ret = fn(kfile, &args); \
	if (copy_to_user(uarg, &args, sizeof(args))) \
		return -EFAULT; \
	return ret; \
} while (0)

static long ng_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct kbase_ng_file *kfile = filp->private_data;
	void __user *uarg = (void __user *)arg;
	void *kctx;

	if (!kfile)
		return -EINVAL;

	switch (cmd) {
	case NG_IOCTL_VERSION_CHECK:
		NG_HANDLE_INOUT(NG_IOCTL_VERSION_CHECK,
				struct ng_ioctl_version_check,
				ng_api_handshake);
		break;
	case NG_IOCTL_VERSION_CHECK_RESERVED:
		NG_HANDLE_INOUT(NG_IOCTL_VERSION_CHECK_RESERVED,
				struct ng_ioctl_version_check,
				ng_api_handshake_dummy);
		break;
	case NG_IOCTL_SET_FLAGS:
		NG_HANDLE_IN(NG_IOCTL_SET_FLAGS,
			     struct ng_ioctl_set_flags,
			     ng_api_set_flags);
		break;
	case NG_IOCTL_GET_GPUPROPS:
		NG_HANDLE_IN(NG_IOCTL_GET_GPUPROPS,
			     struct ng_ioctl_get_gpuprops,
			     ng_api_get_gpuprops);
		break;
	}

	kctx = ng_file_get_kctx_if_setup_complete(kfile);
	if (!kctx)
		return -EPERM;

	switch (cmd) {
	case NG_IOCTL_DISJOINT_QUERY:
		NG_HANDLE_OUT(NG_IOCTL_DISJOINT_QUERY,
			      struct ng_ioctl_disjoint_query,
			      ng_api_disjoint_query);
		break;
	case NG_IOCTL_GET_DDK_VERSION:
		NG_HANDLE_IN(NG_IOCTL_GET_DDK_VERSION,
			     struct ng_ioctl_get_ddk_version,
			     ng_api_get_ddk_version);
		break;
	case NG_IOCTL_GET_CPU_GPU_TIMEINFO:
		NG_HANDLE_INOUT(NG_IOCTL_GET_CPU_GPU_TIMEINFO,
				union ng_ioctl_timeinfo,
				ng_api_get_cpu_gpu_timeinfo);
		break;
	case NG_IOCTL_CONTEXT_PRIORITY_CHECK:
		NG_HANDLE_INOUT(NG_IOCTL_CONTEXT_PRIORITY_CHECK,
				struct ng_ioctl_context_priority_check,
				ng_api_context_priority_check);
		break;
	}

	dev_warn(kfile->ngd->dev, "Unknown ioctl 0x%x nr:%d",
		 cmd, (int)_IOC_NR(cmd));
	return -ENOIOCTLCMD;
}

#undef NG_HANDLE_IN
#undef NG_HANDLE_OUT
#undef NG_HANDLE_INOUT

static int ng_check_flags(int flags)
{
	if (!(flags & O_CLOEXEC))
		return -EINVAL;
	return 0;
}

static unsigned long ng_get_unmapped_area(struct file *filp,
					  unsigned long addr,
					  unsigned long len,
					  unsigned long pgoff,
					  unsigned long flags)
{
	(void)filp;
	(void)addr;
	(void)len;
	(void)pgoff;
	(void)flags;
	return (unsigned long)-EPERM;
}

static int ng_mmap(struct file *filp, struct vm_area_struct *vma)
{
	(void)filp;
	(void)vma;
	return -EPERM;
}

static const struct file_operations ng_fops = {
	.owner = THIS_MODULE,
	.open = ng_open,
	.release = ng_release,
	.unlocked_ioctl = ng_ioctl,
	.compat_ioctl = ng_ioctl,
	.check_flags = ng_check_flags,
	.get_unmapped_area = ng_get_unmapped_area,
	.mmap = ng_mmap,
};

static int ng_get_irq_byname(struct platform_device *pdev,
			     const char *upper, const char *lower)
{
	int irq = platform_get_irq_byname(pdev, upper);

	if (irq < 0)
		irq = platform_get_irq_byname(pdev, lower);
	if (irq < 0)
		dev_err(&pdev->dev, "No IRQ resource '%s'\n", upper);
	return irq;
}

static DEFINE_MUTEX(kbase_ng_probe_lock);

static int ng_probe_locked(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct kbase_ng_device *ngd;
	struct resource *res;
	const u32 *opp_table;
	unsigned long long mem_start, mem_window;
	unsigned int max_freq;
	int ret;

	dev_info(dev, "Kernel DDK version %s", "r44p1-01eac0");
	dev_info(dev, "ngprobe: stage alloc\n");
	ng_brd_mark(NG_BRD_ALLOC, (unsigned int)sizeof(*ngd));

	ngd = kzalloc(sizeof(*ngd), GFP_KERNEL);
	if (!ngd) {
		dev_err(dev, "Allocate device failed\n");
		return -ENOMEM;
	}

	ngd->dev = dev;
	INIT_LIST_HEAD(&ngd->entry);
	mutex_init(&ngd->pm_lock);
	dev_set_drvdata(dev, ngd);

	dev_info(dev, "ngprobe: stage regmap\n");
	ng_brd_mark(NG_BRD_RESOURCE, 0);
	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res) {
		dev_err(dev, "Invalid register resource\n");
		ret = -ENOENT;
		goto err_free;
	}

	mem_start = (unsigned long long)res->start;
	mem_window = (unsigned long long)resource_size(res);
	ng_brd_mark(NG_BRD_WINDOW, (unsigned int)mem_window);
	if (mem_window < NG_MIN_REG_WINDOW) {
		dev_err(dev,
			"Insufficient register space (%llu bytes, need at least 0x%x)\n",
			mem_window, NG_MIN_REG_WINDOW);
		ret = -ENODEV;
		goto err_free;
	}

	dev_info(dev, "ngprobe: stage ioremap/irq\n");
	ng_brd_mark(NG_BRD_IOREMAP, (unsigned int)mem_start);
	ngd->base = ioremap(res->start, resource_size(res));
	if (!ngd->base) {
		dev_err(dev, "Can't remap register window\n");
		ret = -EINVAL;
		goto err_free;
	}

	ng_brd_mark(NG_BRD_IRQ, 0);
	ngd->irq_job = ng_get_irq_byname(pdev, "JOB", "job");
	ngd->irq_mmu = ng_get_irq_byname(pdev, "MMU", "mmu");
	ngd->irq_gpu = ng_get_irq_byname(pdev, "GPU", "gpu");
	ngd->irq_event = ng_get_irq_byname(pdev, "EVENT", "event");
	ngd->irq_pwr = ng_get_irq_byname(pdev, "PWR", "pwr");

	dev_info(dev,
		 "probe dev=%s mem=%llx+%llx irqs JOB=%d MMU=%d GPU=%d EVENT=%d PWR=%d\n",
		 dev_name(dev), mem_start, mem_window,
		 ngd->irq_job, ngd->irq_mmu, ngd->irq_gpu,
		 ngd->irq_event, ngd->irq_pwr);

	if (ngd->irq_job < 0 || ngd->irq_mmu < 0 || ngd->irq_gpu < 0 ||
	    ngd->irq_event < 0 || ngd->irq_pwr < 0) {
		ret = ngd->irq_job < 0 ? ngd->irq_job :
		      ngd->irq_mmu < 0 ? ngd->irq_mmu :
		      ngd->irq_gpu < 0 ? ngd->irq_gpu :
		      ngd->irq_event < 0 ? ngd->irq_event : ngd->irq_pwr;
		goto err_unmap;
	}

	dev_info(dev, "ngprobe: stage gates\n");
	ng_brd_mark(NG_BRD_VENDOR_BRINGUP, 0);
	ngd->bringup = gpufreq_bringup();
	ng_brd_mark(NG_BRD_VENDOR_POWER_CTRL_ENABLE, 0);
	ngd->power_enable = gpufreq_power_ctrl_enable();
	ngd->owned = false;
	ngd->powered = false;
	dev_info(dev, "ngprobe: bringup=%u ctrl_enable=%u\n",
		 ngd->bringup, ngd->power_enable);

	dev_info(dev, "ngprobe: stage power_on\n");
	ng_brd_mark(NG_BRD_POWER_ON_ENTER, 0);
	ret = ng_power_on(ngd);
	dev_info(dev, "ngprobe: power_on ret=%d owned=%d powered=%d\n",
		 ret, ngd->owned, ngd->powered);
	ng_brd_mark(NG_BRD_POWER_ON_DONE, (unsigned int)ret);
	if (ret < 0) {
		dev_err(dev, "Power On Failed ret=%d\n", ret);
		goto err_unmap;
	}

	dev_info(dev, "ngprobe: stage props_read\n");
	ng_brd_mark(NG_BRD_PROPS_ENTER, 0);
	ret = ng_gpuprops_get_props(ngd);
	dev_info(dev, "ngprobe: props_read ret=%d\n", ret);
	if (ret) {
		dev_err(dev, "Failed to read GPU properties ret=%d\n", ret);
		goto err_power_off;
	}

	dev_info(dev, "ngprobe: stage power_off\n");
	ng_brd_mark(NG_BRD_POWER_OFF_ENTER, 0);
	ng_power_off(ngd);
	dev_info(dev, "ngprobe: power_off done owned=%d powered=%d\n",
		 ngd->owned, ngd->powered);

	dev_info(dev, "ngprobe: stage working_table\n");
	ng_brd_mark(NG_BRD_VENDOR_WORKING_TABLE, NG_TARGET_DEFAULT);
	opp_table = gpufreq_get_working_table(NG_TARGET_DEFAULT);
	max_freq = opp_table ? opp_table[0] : 0;
	dev_info(dev, "ngprobe: working_table freq0=%u\n", max_freq);
	ng_brd_mark(NG_BRD_CALCULATE, 0);
	ng_gpuprops_calculate_props(ngd);
	ngd->props.core_props.gpu_freq_khz_max =
		max_freq ? max_freq : NG_GPU_FREQ_KHZ_MAX_DEFAULT;
	dev_info(dev, "ngprobe: gpu_freq_khz_max=%u\n",
		 ngd->props.core_props.gpu_freq_khz_max);
	ngd->gpu_id = ngd->props.raw_props.gpu_id;
	ngd->num_cores = ng_popcount64(ngd->props.raw_props.shader_present);

	dev_info(dev, "ngprobe: stage populate\n");
	ng_brd_mark(NG_BRD_POPULATE, 0);
	/*
	 * Attempt 6 stalled inside the first insmod-context printk after
	 * populate, while the ngbrd kthread kept printing.  From here on the
	 * probe caller only updates the atomic breadcrumbs; the kthread prints
	 * transitions, keepalives, and the final state.
	 */
	ng_brd_quiesce();
	ret = ng_gpuprops_populate_buffer(ngd);
	if (ret) {
		ng_brd_mark(NG_BRD_POPULATE, (unsigned int)ret);
		goto err_unmap;
	}
	/* Post-populate breadcrumb: stage stays 27, detail records completion. */
	ng_brd_mark(NG_BRD_POPULATE, NG_PROP_BUFFER_SIZE);

	ng_brd_mark(NG_BRD_REGISTER, 0);
	scnprintf(ngd->mdev_name, sizeof(ngd->mdev_name), "mali%d",
		  kbase_ng_dev_nr);
	ngd->mdev.minor = MISC_DYNAMIC_MINOR;
	ngd->mdev.name = ngd->mdev_name;
	ngd->mdev.fops = &ng_fops;
	ngd->mdev.mode = 0666;
	ngd->mdev.parent = get_device(dev);

	ng_brd_mark(NG_BRD_SYSFS, 0);
	ret = sysfs_create_group(&dev->kobj, &ng_attr_group);
	if (ret) {
		ng_brd_mark(NG_BRD_SYSFS, (unsigned int)ret);
		put_device(dev);
		ngd->mdev.parent = NULL;
		goto err_unmap;
	}

	mutex_lock(&kbase_ng_dev_lock);
	list_add_tail(&ngd->entry, &kbase_ng_dev_list);
	mutex_unlock(&kbase_ng_dev_lock);

	ng_brd_mark(NG_BRD_MISC_REGISTER, 0);
	ret = misc_register(&ngd->mdev);
	if (ret) {
		ng_brd_mark(NG_BRD_MISC_REGISTER, (unsigned int)ret);
		mutex_lock(&kbase_ng_dev_lock);
		list_del_init(&ngd->entry);
		mutex_unlock(&kbase_ng_dev_lock);
		sysfs_remove_group(&dev->kobj, &ng_attr_group);
		put_device(dev);
		ngd->mdev.parent = NULL;
		goto err_unmap;
	}
	ngd->misc_registered = true;

	kbase_ng_dev_nr++;
	return 0;

err_power_off:
	ng_power_off(ngd);
err_unmap:
	if (ngd->base) {
		iounmap(ngd->base);
		ngd->base = NULL;
	}
err_free:
	dev_set_drvdata(dev, NULL);
	kfree(ngd);
	return ret;
}

static int ng_probe(struct platform_device *pdev)
{
	int ret;

	ng_brd_mark(NG_BRD_PROBE_ENTER, 0);
	ng_brd_start();
	mutex_lock(&kbase_ng_probe_lock);
	ret = ng_probe_locked(pdev);
	mutex_unlock(&kbase_ng_probe_lock);
	/*
	 * On success record probe_done; on failure keep the failing stage that
	 * ng_probe_locked left in the atomic breadcrumb.  The final line is
	 * printed by the ngbrd kthread inside ng_brd_stop(), never by the
	 * insmod task after populate.
	 */
	if (ret == 0)
		ng_brd_mark(NG_BRD_PROBE_DONE, 0);
	atomic_set(&ng_brd_result, ret);
	ng_brd_stop();
	return ret;
}

static int ng_remove(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct kbase_ng_device *ngd = dev_get_drvdata(dev);
	bool free_ngd = false;

	if (!ngd)
		return -ENODEV;

	mutex_lock(&ngd->pm_lock);
	ngd->removed = true;
	mutex_unlock(&ngd->pm_lock);

	mutex_lock(&kbase_ng_dev_lock);
	list_del_init(&ngd->entry);
	mutex_unlock(&kbase_ng_dev_lock);

	if (ngd->misc_registered) {
		misc_deregister(&ngd->mdev);
		ngd->misc_registered = false;
	}
	sysfs_remove_group(&dev->kobj, &ng_attr_group);
	dev_set_drvdata(dev, NULL);

	mutex_lock(&ngd->pm_lock);
	ng_power_off(ngd);
	mutex_unlock(&ngd->pm_lock);

	if (ngd->base) {
		iounmap(ngd->base);
		ngd->base = NULL;
	}

	mutex_lock(&kbase_ng_dev_lock);
	ngd->teardown_done = true;
	if (ngd->refcnt == 0)
		free_ngd = true;
	mutex_unlock(&kbase_ng_dev_lock);

	put_device(dev);
	if (free_ngd)
		kfree(ngd);
	return 0;
}

static const struct of_device_id ng_of_match[] = {
	{ .compatible = "mediatek,mali" },
	{ .compatible = "arm,mali-valhall" },
	{ }
};
MODULE_DEVICE_TABLE(of, ng_of_match);

static struct platform_driver ng_driver = {
	.probe = ng_probe,
	.remove = ng_remove,
	.driver = {
		.name = "kbase_ng",
		.of_match_table = of_match_ptr(ng_of_match),
		.probe_type = PROBE_FORCE_SYNCHRONOUS,
	},
};

static int __init ng_init(void)
{
	return platform_driver_register(&ng_driver);
}

static void __exit ng_exit(void)
{
	platform_driver_unregister(&ng_driver);
}

module_init(ng_init);
module_exit(ng_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Kbase-NG phase3 M3.1 non-DMA core and query driver");
MODULE_AUTHOR("Kbase-NG");
