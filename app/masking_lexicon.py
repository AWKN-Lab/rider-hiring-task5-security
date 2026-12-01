"""脱敏词典（随仓库提交）。

说明：姓名识别采用「词典 + 规则」双通道——
  1) 全名精确词典（候选人名单已知场景，来自业务登记表）；
  2) 规则通道：中文 = 常见姓氏表 + 1~2 个汉字；外文 = 两个首字母大写词（含连字符/撇号/介词粒子）。
词典覆盖生成器所用姓名池；少量生僻姓氏（OOV）刻意不入词典，用于如实度量召回率下限。
"""
from __future__ import annotations

# 常见中文姓氏（覆盖生成器姓名池的全部常规姓氏）
CN_SURNAMES = (
    "王李张刘陈杨黄赵吴周徐孙马朱胡郭何林罗高郑梁谢宋唐许韩冯邓曹彭曾肖田董潘袁蒋蔡余杜叶程苏魏吕丁任沈"
    "姚卢姜崔钟谭陆汪范金石廖贾夏韦付方白邹孟熊秦邱江尹薛闫段雷侯龙史陶黎贺顾毛郝龚邵万钱严覃武戴莫孔向汤"
).strip()

# 中文全名词典（生成器姓名池的常规部分；OOV 生僻姓不入此表）
CN_FULL_NAMES = [
    "王小明", "李小红", "张伟", "刘洋", "陈静", "杨帆", "赵磊", "吴倩", "周杰", "郑爽",
    "孙浩", "马丽", "朱强", "胡军", "郭涛", "林芳", "罗成", "高翔", "郑凯", "梁雪",
    "谢楠", "宋佳", "唐磊", "许晴", "韩雪", "冯刚", "邓超", "曹阳", "彭飞", "曾颖",
    "肖鹏", "田野", "董洁", "潘婷", "袁媛", "蒋欣", "蔡明", "余波", "杜鹃", "程琳",
    "苏杭", "魏东", "吕布", "丁一", "任贤", "沈梦", "姚明", "卢梭", "姜文", "崔健",
    # 双字姓与特殊全名
    "欧阳锋", "上官婉儿", "司马南", "诸葛亮",
]

# 外文全名词典（含连字符、撇号、介词粒子、重音字母）
FOREIGN_FULL_NAMES = [
    "John Smith", "Mary-Jane O'Brien", "José García", "Anna-Marie Müller",
    "Ahmed Al-Farsi", "Jean-Pierre Dubois", "Olga Petrova", "Muhammad bin Abdullah",
    "Sofia Rossi", "Viktor Hansen", "Chloé Martin", "Ivan van der Berg",
]

# 外文姓名规则通道的停用词：地名/门牌惯用词，避免把地址里的英文当人名
FOREIGN_NAME_STOPWORDS = {
    "District", "Street", "Road", "Avenue", "Ave", "Blvd", "Boulevard", "Building",
    "Bldg", "Floor", "Suite", "Room", "No", "Beijing", "Shanghai", "China", "Haidian",
    "Chaoyang", "Pudong", "Jiulong", "Suzhou", "Hangzhou", "Guangzhou", "Shenzhen",
    "Nanjing", "Chengdu", "Wuhan", "Tianjin", "Chongqing", "Xi", "Zhongguancun",
    "Wangfujing", "Xierqi", "Houhai",
}

# 外文姓名介词粒子（小写，允许出现在两个大写词之间）
FOREIGN_PARTICLES = {"van", "von", "de", "der", "del", "la", "bin", "al", "ibn", "abd"}

# 中文地址强关键词（命中其一即视为地址段）
CN_ADDR_KEYWORDS = (
    "省", "自治区", "市", "区", "县", "镇", "乡", "路", "街", "道", "巷", "弄",
    "大道", "大街", "小区", "大厦", "广场", "园区", "号楼", "栋", "幢", "单元", "室",
)
# 英文地址关键词
EN_ADDR_KEYWORDS = (
    "Street", "St.", "Road", "Rd.", "Avenue", "Ave.", "Blvd", "District", "Building",
    "Bldg", "Floor", "Suite", "Room", "No.",
)
