from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class CloudHost:
    node_id: int
    region_id: str
    region_name: str
    zone_id: str
    instance_id: str
    ssh_ip: str
    p2p_ip: str
    private_ip: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass(frozen=True)
class RegionPlan:
    region_id: str
    region_name: str
    zone_id: str
    instance_type: str
    image_id: str
    available: bool
    status: str

    def to_dict(self):
        return asdict(self)
